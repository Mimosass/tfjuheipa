import Foundation

// MARK: - XPC 线格式（RemoteXPC 的对象编码）
//
// 1:1 移植自 `src/rsd/core/xpc.ts`（对应 idevice 的 `xpc::format`）。
// CoreDevice 的 appservice 调用就是把 XPC 消息塞进 HTTP/2 DATA 帧，
// 所以这里自己实现线格式，不依赖 NSXPCConnection。
//
// ## 消息外壳（24 字节，全部小端）
//
//     +0  u32  magic      = 0x29b00b92
//     +4  u32  flags
//     +8  u64  body_len   （对象体字节数，不含外壳）
//     +16 u64  message_id
//     +24 ...  body       （body_len == 0 时没有 body）
//
// ## 对象体
//
//     +0 u32 magic   = 0x42133742
//     +4 u32 version = 5
//     +8 ...   对象树（单个 XpcValue）
//
// ## 对象树：每个节点都以 u32 tag 开头
//
//   tag      值           载荷
//   Null     0x00001000   无
//   Bool     0x00002000   u8 布尔值 + 3 字节填充（固定占 4 字节）
//   Int64    0x00003000   i64
//   UInt64   0x00004000   u64
//   Double   0x00005000   f64（IEEE-754 位模式，小端）
//   Date     0x00007000   i64 纳秒（自 2001-01-01）
//   Data     0x00008000   u32 长度 + 原始字节 + 补零到 4 字节对齐
//   String   0x00009000   u32 长度（含结尾 NUL）+ UTF-8 + NUL + 补零到 4 字节对齐
//   Uuid     0x0000a000   16 字节原始 UUID（没有长度字段）
//   Array    0x0000e000   u32 内容长度 + u32 条目数 + 依次编码的条目
//   Dict     0x0000f000   u32 内容长度 + u32 条目数 + {(键字节 + NUL + 补零), 值}
//   FileTr.  0x0001a000   u64 transferId + 对象体（一个 {s: <u64 长度>} 字典）
//
// 字典的键没有长度字段，靠 NUL 终止；键补齐到 4 字节对齐后再跟值。
// 补零公式与源实现相同：`padding(n) = (4 - n % 4) % 4`。
//
// ## 与 TS 版本的逐符号对照
//
//   OBJECT_MAGIC / OBJECT_VERSION / MESSAGE_MAGIC / MESSAGE_HEADER_LEN
//       → XPC.objectMagic / XPC.objectVersion / XPC.messageMagic / XPC.messageHeaderLength
//   XpcType.*（12 个 tag）        → XpcType.*（同名，另加下划线分组）
//   XpcUInt64 / XpcFileTransfer / XpcDouble / XpcUuid / XpcValue / XpcMessage
//       → 同名 Swift 类型
//   encodeXpcObject / decodeXpcObject   → 同名自由函数（同步 throws）
//   encodeXpcMessage / decodeXpcMessage → 同名自由函数（同步 throws）
//   `decodeXpcMessage` 的 `null` 返回   → 返回 `nil`（补包调用方继续收包）
//   `body: undefined`                   → `body: XpcValue?` 的 `nil`
//
// ## 解码映射
//
//   tag              Swift 分支                              源实现返回
//   Null             .null                                   null
//   Bool             .bool                                   boolean
//   Int64            .int64                                  number（超出安全整数变 bigint）
//   UInt64           .uint64                                 number / bigint
//   Double           .double                                 裸 number
//   Date             .int64(纳秒 / 1_000_000)                Number(value / 1000000n)
//   Data             .data                                   字节容器
//   String           .string                                 string
//   Uuid             .string(十六进制)                        toHex(bytes)
//   Array            .array                                  XpcValue[]
//   Dict             .dictionary（保序）                      普通对象
//   FileTransfer     .dictionary([transferId, descriptor])   普通对象
//
// ## 保守处理（源实现没有、这里显式加上的保护）
//
// 1. 递归深度上限 `XPC.maxDepth = 64`：源实现无上限，靠 JS 引擎栈溢出抛错；
//    Swift 栈溢出会直接杀进程，所以这里改成可捕获的错误。
// 2. 字符串长度 0 直接报错：源实现会返回空串且不前进，导致后续字段错位。
// 3. 所有读写都做边界检查并抛 `XPCError.truncated`：源实现靠 DataView 越界
//    抛 RangeError / TypedArray 静默裁剪，行为不可控。
// 4. 编码端要求 UUID 恰好 16 字节、各长度字段能装进 u32；源实现会静默截断，
//    产出对端无法解析的消息。
// 5. 解码 UInt64 保留 `.uint64`、Double 保留 `.double`：源实现把它们降级成
//    裸 number，重新编码时会变成 Int64 标签（字节不再相等，实测 `big` 会变成
//    空字典、`1.5` 会变成 Int64 的 1）；这里保留标签，保证 decode → encode
//    逐字节往返（见上方「解码映射」）。
// 6. Date 解码成 `.int64(纳秒 / 1_000_000)`：与源实现 `Number(value / 1000000n)`
//    一致（`XpcValue` 联合体里没有 Date 分支，源实现也没有 Date 编码分支）。
// 7. Uuid 解码成十六进制字符串：与源实现 `toHex(bytes)` 一致；只有编码路径
//    才有 `.uuid` 分支（源实现同样只在编码侧接受 XpcUuid）。
// 8. FileTransfer 解码成 `{transferId, descriptor}` 字典，顺序为 transferId 先：
//    与源实现返回的对象字面量形状一致，重编码时走字典分支（源实现同样如此）。
// 9. 字典保留线序（`[(String, XpcValue)]`）：源实现的普通对象对「整数样」键
//    会按数值重排，那属于 JS 语义副作用，不应当复制到线格式里
//    （实测 TS 对 {"2","1","x"} 编码成 1,2,x；本实现保持 2,1,x）。
// 10. 不校验对象版本号 5：源实现只校验魔数，这里保持。
// 11. 编码不做 4 MiB 上限：源实现只在解码侧校验 4 MiB，这里保持。
// 12. `XpcUInt64` 用 `UInt64` 承载：XPC 线格式里 UInt64 只有 8 字节，源实现的
//     bigint 若超过 2^64-1 会在 `setBigUint64` 里按 2^64 取模，Swift 在类型层面
//     就无法表示这种值（构造不出来），比静默取模更安全。

// MARK: - 常量

/// 对象树里的类型标签。数值与源文件 `XpcType` 完全一致。
enum XpcType {
    static let null: UInt32 = 0x0000_1000
    static let bool: UInt32 = 0x0000_2000
    static let int64: UInt32 = 0x0000_3000
    static let uint64: UInt32 = 0x0000_4000
    static let double: UInt32 = 0x0000_5000
    static let date: UInt32 = 0x0000_7000
    static let data: UInt32 = 0x0000_8000
    static let string: UInt32 = 0x0000_9000
    static let uuid: UInt32 = 0x0000_a000
    static let array: UInt32 = 0x0000_e000
    static let dictionary: UInt32 = 0x0000_f000
    static let fileTransfer: UInt32 = 0x0001_a000
}

/// 线格式常量与安全上限。
enum XPC {
    /// 对象体魔数（源 `OBJECT_MAGIC`）。
    static let objectMagic: UInt32 = 0x4213_3742
    /// 对象体版本（源 `OBJECT_VERSION`，解码侧不校验）。
    static let objectVersion: UInt32 = 0x0000_0005
    /// 消息外壳魔数（源 `MESSAGE_MAGIC`）。
    static let messageMagic: UInt32 = 0x29b0_0b92
    /// 消息外壳长度（源导出的 `MESSAGE_HEADER_LEN`）。
    static let messageHeaderLength = 24
    /// 解码侧 body 上限 4 MiB（源实现同名限制）。
    static let maxBodyLength = 4 * 1024 * 1024
    /// JS `Number.MAX_SAFE_INTEGER`：源实现用它校验 messageId。
    static let maxSafeInteger: UInt64 = 9_007_199_254_740_991
    /// 递归深度上限；源实现没有这一项，见文件头「保守处理」第 1 条。
    static let maxDepth = 64
    /// 长度字段是 u32，超过就没法写进线格式。
    static let maxFieldLength = Int(UInt32.max)

    /// 与源实现相同的 4 字节对齐补零数。
    static func padding(_ length: Int) -> Int {
        (4 - (length % 4)) % 4
    }
}

// MARK: - 值类型

/// 无符号 64 位整数包装，用来把「UInt64 语义」和 Int64 的 number 分开。
/// 源实现用 bigint 承载；XPC 线格式只有 8 字节，所以这里用 UInt64。
struct XpcUInt64: Equatable {
    var value: UInt64

    init(_ value: UInt64) {
        self.value = value
    }
}

extension XpcUInt64: ExpressibleByIntegerLiteral {
    init(integerLiteral value: UInt64) {
        self.value = value
    }
}

/// 文件传输描述符（源 `XpcFileTransfer`）。
/// 源实现构造时校验 `transferId` 是安全正整数、`size` 是安全非负整数，这里保持。
struct XpcFileTransfer: Equatable {
    let transferId: UInt64
    let size: UInt64

    init(transferId: UInt64, size: UInt64) throws {
        guard transferId >= 1, transferId <= XPC.maxSafeInteger else {
            throw XPCError.invalidFileTransfer
        }
        guard size <= XPC.maxSafeInteger else {
            throw XPCError.invalidFileTransfer
        }
        self.transferId = transferId
        self.size = size
    }
}

/// 显式的双精度浮点（源 `XpcDouble`）。
/// 源实现里裸 number 一律按 Int64 编码（`Math.trunc`），要发浮点必须包一层。
struct XpcDouble: Equatable {
    let value: Double
}

/// 16 字节 UUID（源 `XpcUuid`）。
/// 编码时写原始 16 字节，没有长度前缀；解码时源实现把它变成十六进制字符串。
struct XpcUuid: Equatable {
    let bytes: Data

    init(_ bytes: Data) {
        self.bytes = bytes
    }

    /// 与源实现相同的随机 UUID v4：填 16 字节后置版本位与变体位。
    static func random() -> XpcUuid {
        var generator = SystemRandomNumberGenerator()
        var raw = [UInt8](repeating: 0, count: 16)
        for index in 0 ..< raw.count {
            raw[index] = UInt8.random(in: UInt8.min ... UInt8.max, using: &generator)
        }
        raw[6] = (raw[6] & 0x0f) | 0x40
        raw[8] = (raw[8] & 0x3f) | 0x80
        return XpcUuid(Data(raw))
    }

    /// 与源实现 `toHex(bytes)` 相同的表示。
    var hex: String {
        Bytes.hex(bytes)
    }
}

/// XPC 对象树。
///
/// 对应源文件 `XpcValue` 联合体：`null | boolean | number | XpcUInt64 |
/// XpcFileTransfer | XpcDouble | XpcUuid | string | 字节容器 | XpcValue[] | 字典`。
/// 由于 Swift 里 Int64 与 UInt64 / Double 是不同类型，这里拆成独立分支
/// （源实现的裸 `number` 分支在编码时等价于 `.int64`）。
/// 字典用有序数组承载键值对，保证编码后的字节序与插入顺序一致。
indirect enum XpcValue {
    case null
    case bool(Bool)
    case int64(Int64)
    case uint64(XpcUInt64)
    case double(XpcDouble)
    case data(Data)
    case string(String)
    case uuid(XpcUuid)
    case array([XpcValue])
    /// 保留键顺序，避免编码后字节序与源实现不一致。
    case dictionary([(key: String, value: XpcValue)])
    case fileTransfer(XpcFileTransfer)
}

// MARK: - 便捷访问（不影响线格式）

extension XpcValue {
    /// 字典按插入顺序取值，同键取第一个。
    subscript(key: String) -> XpcValue? {
        guard case .dictionary(let pairs) = self else { return nil }
        return pairs.first { $0.key == key }?.value
    }

    var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    var dictionaryValue: [(key: String, value: XpcValue)]? {
        guard case .dictionary(let pairs) = self else { return nil }
        return pairs
    }

    var arrayValue: [XpcValue]? {
        guard case .array(let items) = self else { return nil }
        return items
    }

    var stringValue: String? {
        guard case .string(let text) = self else { return nil }
        return text
    }

    var dataValue: Data? {
        guard case .data(let bytes) = self else { return nil }
        return bytes
    }

    var boolValue: Bool? {
        guard case .bool(let flag) = self else { return nil }
        return flag
    }

    /// 整数值：Int64 原样，UInt64 在 Int64 范围内时降级。
    var intValue: Int64? {
        switch self {
        case .int64(let number): return number
        case .uint64(let number): return number.value <= UInt64(Int64.max) ? Int64(number.value) : nil
        default: return nil
        }
    }

    var doubleValue: Double? {
        switch self {
        case .double(let number): return number.value
        case .int64(let number): return Double(number)
        case .uint64(let number): return Double(number.value)
        default: return nil
        }
    }
}

extension XpcValue: Equatable {
    static func == (lhs: XpcValue, rhs: XpcValue) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null): return true
        case (.bool(let a), .bool(let b)): return a == b
        case (.int64(let a), .int64(let b)): return a == b
        case (.uint64(let a), .uint64(let b)): return a == b
        case (.double(let a), .double(let b)): return a == b
        case (.data(let a), .data(let b)): return a == b
        case (.string(let a), .string(let b)): return a == b
        case (.uuid(let a), .uuid(let b)): return a == b
        case (.array(let a), .array(let b)): return a == b
        case (.dictionary(let a), .dictionary(let b)):
            guard a.count == b.count else { return false }
            for (index, pair) in a.enumerated() {
                guard pair.key == b[index].key, pair.value == b[index].value else { return false }
            }
            return true
        case (.fileTransfer(let a), .fileTransfer(let b)): return a == b
        default: return false
        }
    }
}

/// 解码出来的消息（源 `XpcMessage`）。
/// `body == nil` 对应源实现的 `body === undefined`（body_len 为 0）。
struct XpcMessage {
    let flags: UInt32
    let messageId: UInt64
    let body: XpcValue?
}

// MARK: - 错误

enum XPCError: LocalizedError {
    case objectTooShort
    case badObjectMagic
    case badMessageMagic
    case bodyLengthInvalid
    case messageIdOutOfRange
    case unknownType(UInt32)
    case truncated
    case invalidStringLength
    case unterminatedKey
    case fieldTooLarge
    case invalidUuidLength
    case invalidFileTransfer
    case depthExceeded

    var errorDescription: String? {
        switch self {
        case .objectTooShort: return "XPC 对象数据过短"
        case .badObjectMagic: return "XPC 对象魔数不对"
        case .badMessageMagic: return "XPC 消息魔数不对"
        case .bodyLengthInvalid: return "XPC body 长度无效或超过4MiB限制"
        case .messageIdOutOfRange: return "XPC messageId 超出安全整数范围"
        case .unknownType(let tag): return "XPC 未知类型 0x\(String(tag, radix: 16))"
        case .truncated: return "XPC 数据截断"
        case .invalidStringLength: return "XPC 字符串长度无效"
        case .unterminatedKey: return "XPC 字典键没有终止符"
        case .fieldTooLarge: return "XPC 字段长度超过 u32"
        case .invalidUuidLength: return "XPC UUID 必须是 16 字节"
        case .invalidFileTransfer: return "XPC 文件传输标识或长度无效"
        case .depthExceeded: return "XPC 嵌套层级超过上限"
        }
    }
}

// MARK: - 编码

/// 把值编码成完整对象体：magic + 版本 + 对象树（与源 `encodeXpcObject` 一致）。
func encodeXpcObject(_ value: XpcValue) throws -> Data {
    var output = Data()
    output.append(Bytes.u32le(XPC.objectMagic))
    output.append(Bytes.u32le(XPC.objectVersion))
    try XPCEncoder.append(value, depth: 0, into: &output)
    return output
}

/// 编码整条消息：24 字节外壳 + 对象体。
/// `body` 为 nil 时输出空对象体（源实现传 `undefined` 的语义）。
func encodeXpcMessage(_ flags: UInt32, _ messageId: UInt64, _ body: XpcValue? = nil) throws -> Data {
    let encoded: Data
    if let body {
        encoded = try encodeXpcObject(body)
    } else {
        encoded = Data()
    }
    var output = Data()
    output.reserveCapacity(XPC.messageHeaderLength + encoded.count)
    output.append(Bytes.u32le(XPC.messageMagic))
    output.append(Bytes.u32le(flags))
    output.append(Bytes.u64le(UInt64(encoded.count)))
    output.append(Bytes.u64le(messageId))
    output.append(encoded)
    return output
}

private enum XPCEncoder {
    static func append(_ value: XpcValue, depth: Int, into output: inout Data) throws {
        guard depth <= XPC.maxDepth else { throw XPCError.depthExceeded }

        switch value {
        case .null:
            output.append(Bytes.u32le(XpcType.null))

        case .bool(let flag):
            output.append(Bytes.u32le(XpcType.bool))
            // 固定 4 字节：低字节是布尔值，其余补零。
            output.append(contentsOf: [flag ? 1 : 0, 0, 0, 0] as [UInt8])

        case .int64(let number):
            output.append(Bytes.u32le(XpcType.int64))
            output.append(Bytes.u64le(UInt64(bitPattern: number)))

        case .uint64(let number):
            output.append(Bytes.u32le(XpcType.uint64))
            output.append(Bytes.u64le(number.value))

        case .double(let number):
            output.append(Bytes.u32le(XpcType.double))
            output.append(Bytes.u64le(number.value.bitPattern))

        case .uuid(let uuid):
            guard uuid.bytes.count == 16 else { throw XPCError.invalidUuidLength }
            output.append(Bytes.u32le(XpcType.uuid))
            output.append(uuid.bytes)

        case .string(let text):
            let utf8 = Bytes.utf8(text)
            let length = utf8.count + 1 // 含结尾 NUL
            guard length <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            output.append(Bytes.u32le(XpcType.string))
            output.append(Bytes.u32le(UInt32(length)))
            output.append(utf8)
            // NUL 本身 + 把含 NUL 的长度补齐到 4 字节。
            output.append(Data(repeating: 0, count: 1 + XPC.padding(length)))

        case .data(let bytes):
            guard bytes.count <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            output.append(Bytes.u32le(XpcType.data))
            output.append(Bytes.u32le(UInt32(bytes.count)))
            output.append(bytes)
            output.append(Data(repeating: 0, count: XPC.padding(bytes.count)))

        case .array(let items):
            guard items.count <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            var body = Data()
            body.append(Bytes.u32le(UInt32(items.count)))
            for item in items {
                try append(item, depth: depth + 1, into: &body)
            }
            guard body.count <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            output.append(Bytes.u32le(XpcType.array))
            output.append(Bytes.u32le(UInt32(body.count)))
            output.append(body)

        case .dictionary(let pairs):
            guard pairs.count <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            var body = Data()
            body.append(Bytes.u32le(UInt32(pairs.count)))
            for (key, item) in pairs {
                let keyBytes = Bytes.utf8(key)
                let keyLength = keyBytes.count + 1 // 含结尾 NUL
                guard keyLength <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
                body.append(keyBytes)
                body.append(Data(repeating: 0, count: 1 + XPC.padding(keyLength)))
                try append(item, depth: depth + 1, into: &body)
            }
            guard body.count <= XPC.maxFieldLength else { throw XPCError.fieldTooLarge }
            output.append(Bytes.u32le(XpcType.dictionary))
            output.append(Bytes.u32le(UInt32(body.count)))
            output.append(body)

        case .fileTransfer(let transfer):
            output.append(Bytes.u32le(XpcType.fileTransfer))
            output.append(Bytes.u64le(transfer.transferId))
            // 与源实现一致：载荷是 {s: <UInt64 长度>} 字典。
            try append(
                .dictionary([("s", .uint64(XpcUInt64(transfer.size)))]),
                depth: depth + 1,
                into: &output
            )
        }
    }
}

// MARK: - 解码

/// 解码完整对象体（源 `decodeXpcObject`）。只校验魔数，不校验版本。
func decodeXpcObject(_ bytes: Data) throws -> XpcValue {
    guard bytes.count >= 8 else { throw XPCError.objectTooShort }
    let magic = try Bytes.readU32LE(bytes, 0)
    guard magic == XPC.objectMagic else { throw XPCError.badObjectMagic }
    var cursor = XPCCursor(bytes: bytes, offset: 8)
    return try XPCDecoder.decodeValue(&cursor, depth: 0)
}

/// 解一条消息；数据不足时返回 nil（调用方继续收包），其余错误照抛。
/// 返回值里的 `consumed` 是这条消息占用的总字节数（含外壳）。
func decodeXpcMessage(_ bytes: Data) throws -> (message: XpcMessage, consumed: Int)? {
    guard bytes.count >= XPC.messageHeaderLength else { return nil }
    let magic = try Bytes.readU32LE(bytes, 0)
    guard magic == XPC.messageMagic else { throw XPCError.badMessageMagic }

    let flags = try Bytes.readU32LE(bytes, 4)
    let rawBodyLength = try Bytes.readU64LE(bytes, 8)
    let rawMessageId = try Bytes.readU64LE(bytes, 16)

    // u64 先按 4 MiB 限制收敛，等价于源实现的「安全整数 + 非负 + 上限」三查。
    guard rawBodyLength <= UInt64(XPC.maxBodyLength) else { throw XPCError.bodyLengthInvalid }
    guard rawMessageId <= XPC.maxSafeInteger else { throw XPCError.messageIdOutOfRange }

    let bodyLength = Int(rawBodyLength)
    guard bytes.count >= XPC.messageHeaderLength + bodyLength else { return nil }

    let body: XpcValue?
    if bodyLength > 0 {
        let start = bytes.startIndex + XPC.messageHeaderLength
        let slice = bytes[start ..< start + bodyLength]
        body = try decodeXpcObject(Data(slice))
    } else {
        body = nil
    }

    return (
        XpcMessage(flags: flags, messageId: rawMessageId, body: body),
        XPC.messageHeaderLength + bodyLength
    )
}

private struct XPCCursor {
    let bytes: Data
    var offset: Int

    var count: Int { bytes.count }

    mutating func u32() throws -> UInt32 {
        let value: UInt32
        do {
            value = try Bytes.readU32LE(bytes, offset)
        } catch {
            throw XPCError.truncated
        }
        offset += 4
        return value
    }

    mutating func u64() throws -> UInt64 {
        let value: UInt64
        do {
            value = try Bytes.readU64LE(bytes, offset)
        } catch {
            throw XPCError.truncated
        }
        offset += 8
        return value
    }

    mutating func take(_ length: Int) throws -> Data {
        guard length >= 0, offset >= 0, offset + length <= bytes.count else {
            throw XPCError.truncated
        }
        let start = bytes.startIndex + offset
        let slice = bytes[start ..< start + length]
        offset += length
        return Data(slice)
    }

    mutating func skip(_ length: Int) throws {
        guard length >= 0, offset >= 0, offset + length <= bytes.count else {
            throw XPCError.truncated
        }
        offset += length
    }
}

private enum XPCDecoder {
    static func decodeValue(_ cursor: inout XPCCursor, depth: Int) throws -> XpcValue {
        guard depth <= XPC.maxDepth else { throw XPCError.depthExceeded }
        let type = try cursor.u32()

        switch type {
        case XpcType.null:
            return .null

        case XpcType.bool:
            // 源实现只读第一个字节，但整 4 字节都要吃掉。
            let raw = try cursor.take(4)
            return .bool(raw[raw.startIndex] != 0)

        case XpcType.int64:
            return .int64(Int64(bitPattern: try cursor.u64()))

        case XpcType.uint64:
            return .uint64(XpcUInt64(try cursor.u64()))

        case XpcType.double:
            return .double(XpcDouble(value: Double(bitPattern: try cursor.u64())))

        case XpcType.date:
            // 与源实现一致：纳秒 / 1_000_000，丢掉 Date 语义。
            let nanoseconds = Int64(bitPattern: try cursor.u64())
            return .int64(nanoseconds / 1_000_000)

        case XpcType.fileTransfer:
            // 与源实现一致：返回 {transferId, descriptor} 普通对象。
            let transferId = try cursor.u64()
            let descriptor = try decodeValue(&cursor, depth: depth + 1)
            return .dictionary([
                ("transferId", .uint64(XpcUInt64(transferId))),
                ("descriptor", descriptor),
            ])

        case XpcType.data:
            let length = Int(try cursor.u32())
            let payload = try cursor.take(length)
            try cursor.skip(XPC.padding(length))
            return .data(payload)

        case XpcType.string:
            let length = Int(try cursor.u32())
            guard length >= 1 else { throw XPCError.invalidStringLength }
            let payload = try cursor.take(length - 1)
            // 结尾 NUL + 把含 NUL 的长度补齐到 4 字节。
            try cursor.skip(1 + XPC.padding(length))
            return .string(Bytes.fromUtf8(payload))

        case XpcType.uuid:
            let payload = try cursor.take(16)
            // 与源实现一致：解码成十六进制字符串。
            return .string(Bytes.hex(payload))

        case XpcType.array:
            _ = try cursor.u32() // 内容长度；源实现同样丢弃，按条目数遍历
            let itemCount = try cursor.u32()
            var items: [XpcValue] = []
            items.reserveCapacity(min(Int(itemCount), 64))
            for _ in 0 ..< itemCount {
                items.append(try decodeValue(&cursor, depth: depth + 1))
            }
            return .array(items)

        case XpcType.dictionary:
            _ = try cursor.u32() // 内容长度，同上
            let pairCount = try cursor.u32()
            var pairs: [(key: String, value: XpcValue)] = []
            pairs.reserveCapacity(min(Int(pairCount), 64))
            for _ in 0 ..< pairCount {
                let key = try readKey(&cursor)
                pairs.append((key, try decodeValue(&cursor, depth: depth + 1)))
            }
            return .dictionary(pairs)

        default:
            throw XPCError.unknownType(type)
        }
    }

    /// 键没有长度字段：扫到 NUL 为止，然后跳过 NUL 与 4 字节对齐补零。
    private static func readKey(_ cursor: inout XPCCursor) throws -> String {
        let start = cursor.bytes.startIndex
        var end = cursor.offset
        while end < cursor.count, cursor.bytes[start + end] != 0 {
            end += 1
        }
        guard end < cursor.count else { throw XPCError.unterminatedKey }

        let keyBytes = cursor.bytes[start + cursor.offset ..< start + end]
        let keyLength = end - cursor.offset + 1 // 含结尾 NUL
        try cursor.skip(keyLength + XPC.padding(keyLength))
        return Bytes.fromUtf8(Data(keyBytes))
    }
}
