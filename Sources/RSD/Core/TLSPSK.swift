import CryptoKit
import Foundation

// MARK: - 文件说明
//
// 这是一个**手写的 TLS 1.3（RFC 8446）客户端**，专供 Apple RSD（Remote Service Discovery）
// 隧道使用。
//
// ## 为什么不能用系统 API
//
// RSD 隧道的外层是 TLS 1.3 + **外部预共享密钥（external PSK）**。Apple 的公开 API
// （Network.framework 的 TLS 选项、Security.framework 的 SSL*/SSLSetPSK*、URLSession）
// 都不暴露「外部 PSK + psk_dhe_ke」这条路径，所以记录层和握手协议必须自己实现。
//
// ## 支持范围（只有这些）
//
// - 角色：**只有客户端**。
// - 密钥交换模式：**只有 psk_dhe_ke**（`psk_key_exchange_modes = [1]`），同时仍然携带
//   `key_share`（x25519），即 PSK 与 ECDHE 都参与密钥派生。不支持 psk_ke（纯 PSK 不提供
//   前向保密）、不支持 early data（0-RTT）、不支持 session resumption 的 ticket 流程。
// - 密码套件：`TLS_AES_128_GCM_SHA256`(0x1301) 与 `TLS_AES_256_GCM_SHA384`(0x1302)。
//   不实现 ChaCha20-Poly1305 套件（RSD 侧不用）。
// - 收：ServerHello、EncryptedExtensions、Finished、NewSessionTicket（解析后丢弃）、
//   KeyUpdate（重算密钥，见下方说明）、alert（转成可读错误）。
// - 发：ClientHello、Finished、application_data、close_notify。
//
// ## 明确不支持（遇到就报错，不会静默错下去）
//
// - HelloRetryRequest（HRR）：我们只提供 x25519 一个群，正常情况下不会触发；一旦收到就抛
//   `helloRetryRequestUnsupported`，因为 HRR 会让 transcript 变换（把 ClientHello1 换成
//   message_hash）而且 binder 要重算，属于容易写错又不常用的分支。
// - 证书认证 / 签名算法校验 / Certificate、CertificateVerify：纯 PSK 握手没有证书，
//   服务器若发证书相关消息直接报错。
// - 密钥更新（KeyUpdate）在**接收方向**是完整实现的：收到后按
//   `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)` 重新推导本方向的
//   traffic secret、重新算 key/iv、序列号清零；如果对端带的 request_update 是
//   update_requested(1)，我们还必须回一条 `request_update = update_not_requested(0)`
//   的 KeyUpdate（RFC 8446 §7.2）。这里选择「重算密钥」而不是「直接报错」，理由是隧道是
//   长连接，报错会让整条隧道断掉，而重算只是一次 HKDF-Expand-Label。发送方向同样实现了
//   主动 KeyUpdate：写序列号逼近 2^24（AES-GCM 的安全上限）时自动换钥匙。
// - 不支持会话恢复（PSK 只用于当前这条连接的外部 PSK 身份）。
// - 不做 ALPN / SNI 之外的应用层协商（SNI 可选，仅在上层给了 serverName 时发送）。
//
// ## 记录层要点
//
// - 外层：`type(1) || legacy_record_version(0x0303)(2) || length(2)`，握手完成后 type 恒为 23。
// - TLSInnerPlaintext = `content || content_type(1) || 零填充`，解密后从尾部反向找第一个
//   非零字节，它就是真实的 content_type。
// - nonce = `iv XOR 序列号`，序列号是 64 bit 大端，右对齐到 12 字节 nonce 的最低 8 字节；
//   两个方向的序列号各自独立从 0 开始，并且换钥匙（KeyUpdate）后清零。
// - AEAD 的 AAD 就是那条记录的 5 字节外层头（长度字段按真实密文长度算）。
//
// ## 真机上握手失败，先怀疑这三项
//
// 1. **PSK identity 取值**：外部 PSK 的 identity 是双方约定的标签，不是密钥本身，也不是
//    某个人类可读名字。不同 RSD 场景（配对后首次连接 / 重连 / 不同 pin 分组）拿到的
//    identity 与 PSK 必须成对匹配。identity 错了，服务器通常回 `unknown_psk_identity(115)`
//    或 `illegal_parameter(47)`，本文件会把 alert 名字打进错误描述里。
// 2. **密码套件**：本实现固定按 SHA-256 绑定 PSK（binder 用 SHA-256 算）。如果对端选
//    `0x1302`（SHA-384 套件），binder 的哈希对不上，我们会抛 `pskHashMismatch`。此时要么
//    让对端只用 0x1301，要么把下面的 `pskHash` 改成 `.sha384`（那 PSK 也必须是 SHA-384
//    语义的那一把）。
// 3. **扩展顺序 / 内容**：`pre_shared_key` 必须是 ClientHello 的**最后一个扩展**（RFC 8446
//    §4.2.11）；binder 的 Truncate 必须「长度字段按真实 binder 存在来写、但字节只到
//    binders 的总长度字段为止」。这两点错一个字节，服务器就只回一个 `decrypt_error(51)`，
//    日志里看不出原因。本文件把 Truncate 的偏移在构造时算好并断言长度，改代码时不要打破
//    这个不变量。
// 4. 次要怀疑项：`legacy_session_id` 必须 32 字节且被 ServerHello 原样回显；`key_share`
//    的群必须是我们 offer 的 x25519。
// 5. 兜底项：本实现**不发** dummy change_cipher_spec（中间件兼容用，RFC 8446 附录 D.4
//    的话题）。我们发送 32 字节 legacy_session_id 就已经在「兼容模式」的形态上，但对端
//    按规范必须忽略 CCS，也不会要求我们发；这条直连设备、没有中间件，所以省掉了。如果
//    真机在 ServerHello 之后毫无响应地卡住，可以先把下面标记处打开、在 ClientHello 之后
//    插一条 `14 03 03 00 01 01` 再试，用来排除「对端实现要求兼容模式收尾」这种少见情况。
//
// ## 依赖约定
//
// 只 import Foundation + CryptoKit：不引入第三方库、不用 CommonCrypto、不用 Security.framework
// 的 SSL。底层传输走 ByteStream.swift 里的 `ByteStream` / `BufferedReader` / `writeAll` /
// `streamMaxChunk`。TLS 1.3 的 HKDF 必须用 SHA-256/384，因此这里**不复用**
// `RSDCrypto.hkdfSha512`，而是在本文件内用 `HKDF<SHA256>` / `HKDF<SHA384>` 实现
// `HKDF-Expand-Label`。

// MARK: - 错误

/// TLS 1.3 握手中可能失败的具体阶段。所有错误都带阶段信息，便于日志定位。
enum TLSPSKError: LocalizedError {
    /// 配置有问题（PSK 长度、identity 长度、超时值）。
    case invalidConfiguration(String)
    /// 已经握手过了。
    case alreadyHandshaken
    /// 握手尚未完成就调用了 read/write。
    case handshakeIncomplete(String)
    /// 握手超时（秒）。
    case handshakeTimeout(TimeInterval)
    /// 握手期间连接被对端关闭。
    case streamClosed(String)
    /// 记录头读到了但记录体不完整。
    case truncatedRecord(String)
    /// 记录长度超过 TLS 1.3 允许的 2^14 + 256。
    case recordOverflow(Int)
    /// 外层记录的 legacy_record_version 不是 0x0303。
    case badRecordVersion(UInt16)
    /// 某个阶段收到了不该出现的记录类型。
    case unexpectedRecord(type: UInt8, phase: String)
    /// AEAD 解密 / 标签校验失败（通常意味着密钥派生或序列号对不上）。
    case decryptFailed(String)
    /// 报文结构不合法（长度不足、字段越界、多余字节）。
    case malformed(String)
    /// supported_versions 没有协商到 TLS 1.3。
    case unsupportedVersion(UInt16)
    /// 收到 HelloRetryRequest（本实现不支持）。
    case helloRetryRequestUnsupported
    /// 服务器选了我们没实现或没提供的套件。
    case unsupportedCipherSuite(UInt16)
    /// 服务器选的套件的哈希与 PSK 绑定的哈希不一致（按 RFC 8446 §4.2.11 必须一致）。
    case pskHashMismatch(cipherSuite: UInt16, pskHashBytes: Int)
    /// 服务器选了非 x25519 的群（或 key_share 缺字段）。
    case unsupportedGroup(UInt16)
    /// key_share 内容不合法。
    case badKeyShare(String)
    /// ServerHello 里没有 pre_shared_key，或它没有选中我们的 PSK。
    case pskNotAccepted
    /// selected_identity 不是 0。
    case pskIdentityMismatch(UInt16)
    /// 握手消息顺序不对。
    case handshakeOrderViolation(expected: String, got: UInt8)
    /// Finished 的 verify_data 与本地计算不一致。
    case finishedMismatch(String)
    /// 对端发来 alert，附带可读名字。
    case serverAlert(level: UInt8, description: UInt8, inbound: String)
    /// 握手完成后收到了不认识的 post-handshake 握手消息。
    case unexpectedPostHandshakeMessage(UInt8)
    /// read(max:) 的参数不是正数。
    case invalidReadSize
    /// KeyUpdate 报文结构不合法。
    case keyUpdateMalformed(String)
    /// 内部不变量被破坏（理论上不该出现）。
    case internalFailure(String)

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let detail):
            return "TLS 配置无效：\(detail)"
        case .alreadyHandshaken:
            return "TLS 握手已经完成过，不能重复执行"
        case .handshakeIncomplete(let operation):
            return "TLS 握手尚未完成，不能执行 \(operation)"
        case .handshakeTimeout(let seconds):
            return "TLS 握手超时（\(seconds) 秒）"
        case .streamClosed(let phase):
            return "TLS 在\(phase)被对端关闭连接"
        case .truncatedRecord(let detail):
            return "TLS 记录不完整：\(detail)"
        case .recordOverflow(let length):
            return "TLS 记录长度 \(length) 超过 2^14+256 上限"
        case .badRecordVersion(let version):
            return "TLS 外层记录版本号 0x\(String(format: "%04x", version))，期望 0x0303（握手期也接受 0x0301）"
        case .unexpectedRecord(let type, let phase):
            return "TLS 在\(phase)收到类型 \(type) 的记录"
        case .decryptFailed(let detail):
            return "TLS 记录解密失败（\(detail)）"
        case .malformed(let detail):
            return "TLS 报文结构非法：\(detail)"
        case .unsupportedVersion(let version):
            return "TLS 服务器选择版本 0x\(String(format: "%04x", version))，本实现只支持 TLS 1.3（0x0304）"
        case .helloRetryRequestUnsupported:
            return "TLS 收到 HelloRetryRequest，本实现只提供 x25519 单一 key_share，不支持 HRR"
        case .unsupportedCipherSuite(let suite):
            return "TLS 服务器选择套件 0x\(String(format: "%04x", suite))，本实现只支持 0x1301 / 0x1302"
        case .pskHashMismatch(let suite, let bytes):
            return "TLS 服务器选择套件 0x\(String(format: "%04x", suite))，其哈希与 PSK 绑定的哈希（\(bytes) 字节）不一致，binder 无法校验"
        case .unsupportedGroup(let group):
            return "TLS 服务器选择密钥交换群 0x\(String(format: "%04x", group))，本实现只支持 x25519（0x001d）"
        case .badKeyShare(let detail):
            return "TLS key_share 不合法：\(detail)"
        case .pskNotAccepted:
            return "TLS 服务器没有接受我们的 PSK（ServerHello 缺少 pre_shared_key 或未选中 identity 0）"
        case .pskIdentityMismatch(let identity):
            return "TLS 服务器选中了 PSK identity \(identity)，但我们只提供了 identity 0"
        case .handshakeOrderViolation(let expected, let got):
            return "TLS 握手顺序错误：期望 \(expected)，实际收到握手类型 \(got)"
        case .finishedMismatch(let peer):
            return "TLS \(peer)Finished 的 verify_data 与本地计算不一致（可能密钥派生或 transcript 顺序有误）"
        case .serverAlert(let level, let description, let inbound):
            return "TLS 对端发来 alert：level=\(level) description=\(Self.alertName(description))（收到 \(inbound)）"
        case .unexpectedPostHandshakeMessage(let type):
            return "TLS 握手完成后收到不支持的握手消息类型 \(type)"
        case .invalidReadSize:
            return "TLS read(max:) 要求 max 为正整数"
        case .keyUpdateMalformed(let detail):
            return "TLS KeyUpdate 报文不合法：\(detail)"
        case .internalFailure(let detail):
            return "TLS 内部不变量被破坏：\(detail)"
        }
    }

    /// RFC 8446 §6.2 的 alert description 名字表（只列常见项，其余给数值）。
    static func alertName(_ description: UInt8) -> String {
        switch description {
        case 0: return "close_notify(0)"
        case 10: return "unexpected_message(10)"
        case 20: return "bad_record_mac(20)"
        case 22: return "record_overflow(22)"
        case 30: return "decompression_failure(30)"
        case 40: return "handshake_failure(40)"
        case 42: return "bad_certificate(42)"
        case 43: return "unsupported_certificate(43)"
        case 44: return "certificate_revoked(44)"
        case 45: return "certificate_expired(45)"
        case 46: return "certificate_unknown(46)"
        case 47: return "illegal_parameter(47)"
        case 48: return "unknown_ca(48)"
        case 49: return "access_denied(49)"
        case 50: return "decode_error(50)"
        case 51: return "decrypt_error(51)"
        case 70: return "protocol_version(70)"
        case 71: return "insufficient_security(71)"
        case 80: return "internal_error(80)"
        case 86: return "inappropriate_fallback(86)"
        case 90: return "user_canceled(90)"
        case 100: return "no_application_protocol(100)"
        case 109: return "missing_extension(109)"
        case 110: return "unsupported_extension(110)"
        case 112: return "unrecognized_name(112)"
        case 113: return "bad_certificate_status_response(113)"
        case 115: return "unknown_psk_identity(115)"
        case 116: return "certificate_required(116)"
        default: return "(\(description))"
        }
    }
}

// MARK: - 线上编码

/// TLS 的大端定长编码。所有长度前缀都在这里生成，避免各调用点手写字节。
/// TLS 线格式编码辅助。
/// 内部可见（而非 private）：这些函数正是当初 ClientHello extension 长度漏算 binder
/// 那类缺陷的高发处，需要常驻单元测试覆盖。
enum TLSWire {

    static func u8(_ value: UInt8) -> Data {
        Data([value])
    }

    static func u16(_ value: UInt16) -> Data {
        Data([UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)])
    }

    static func u24(_ value: Int) -> Data {
        Data([
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF),
        ])
    }

    static func u32(_ value: UInt32) -> Data {
        Data([
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF),
        ])
    }

    /// `opaque body<0..2^8-1>`
    static func vec8(_ body: Data) -> Data {
        u8(UInt8(truncatingIfNeeded: body.count)) + body
    }

    /// `opaque body<0..2^16-1>`
    static func vec16(_ body: Data) -> Data {
        u16(UInt16(truncatingIfNeeded: body.count)) + body
    }

    /// `opaque body<0..2^24-1>`
    static func vec24(_ body: Data) -> Data {
        u24(body.count) + body
    }

    /// 扩展：`type(2) || length(2) || body`
    static func ext(_ type: UInt16, _ body: Data) -> Data {
        u16(type) + u16(UInt16(truncatingIfNeeded: body.count)) + body
    }

    /// 外层记录头：`type(1) || legacy_record_version(2) || length(2)`
    ///
    /// RFC 8446 §5.1：「a record containing an initial ClientHello SHOULD have
    /// version 0x0301 (reflecting TLS 1.0) and a record containing a second
    /// ClientHello or a ServerHello MUST have version 0x0303」。
    /// 初始 ClientHello 用 0x0301 是为了兼容老中间件。
    static func recordHeader(type: UInt8, length: Int, version: UInt16 = 0x0303) -> Data {
        u8(type) + u16(version) + u16(UInt16(truncatingIfNeeded: length))
    }

    /// 握手消息：`msg_type(1) || length(3) || body`
    static func handshakeMessage(type: UInt8, body: Data) -> Data {
        u8(type) + u24(body.count) + body
    }

    /// 把一个或多个 `Data` 拼起来（Bytes.concat 的数组重载已存在，这里只为读起来顺）。
    static func join(_ parts: [Data]) -> Data {
        var out = Data()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for part in parts { out.append(part) }
        return out
    }

    /// 拆 TLSInnerPlaintext：`content || content_type || 零填充`。
    /// 从尾部找第一个非零字节即为 content_type，它之前是 content，之后必须全是零。
    static func splitInnerPlaintext(_ inner: Data) throws -> (type: UInt8, content: Data) {
        guard let last = inner.lastIndex(where: { $0 != 0 }) else {
            throw TLSPSKError.decryptFailed("TLSInnerPlaintext 全是零，找不到 content_type")
        }
        let contentType = inner[last]
        let contentStart = inner.startIndex
        let content = inner[contentStart..<last]
        return (contentType, Data(content))
    }
}

// MARK: - 字节读取器

/// 带偏移的结构化读取器。所有越界都转成 `malformed`，不返回半截数据。
private struct TLSReader {

    private let bytes: [UInt8]
    private var index: Int = 0

    init(_ data: Data) {
        self.bytes = [UInt8](data)
    }

    var remaining: Int { bytes.count - index }
    var isAtEnd: Bool { index >= bytes.count }

    mutating func u8(_ what: String) throws -> UInt8 {
        guard remaining >= 1 else { throw TLSPSKError.malformed("\(what)：需要 1 字节，只剩 \(remaining)") }
        defer { index += 1 }
        return bytes[index]
    }

    mutating func u16(_ what: String) throws -> UInt16 {
        guard remaining >= 2 else { throw TLSPSKError.malformed("\(what)：需要 2 字节，只剩 \(remaining)") }
        defer { index += 2 }
        return UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
    }

    mutating func u24(_ what: String) throws -> Int {
        guard remaining >= 3 else { throw TLSPSKError.malformed("\(what)：需要 3 字节，只剩 \(remaining)") }
        defer { index += 3 }
        return Int(bytes[index]) << 16 | Int(bytes[index + 1]) << 8 | Int(bytes[index + 2])
    }

    mutating func u32(_ what: String) throws -> UInt32 {
        guard remaining >= 4 else { throw TLSPSKError.malformed("\(what)：需要 4 字节，只剩 \(remaining)") }
        defer { index += 4 }
        return UInt32(bytes[index]) << 24
            | UInt32(bytes[index + 1]) << 16
            | UInt32(bytes[index + 2]) << 8
            | UInt32(bytes[index + 3])
    }

    mutating func take(_ count: Int, _ what: String) throws -> Data {
        guard count >= 0 else { throw TLSPSKError.malformed("\(what)：长度为负") }
        guard remaining >= count else {
            throw TLSPSKError.malformed("\(what)：需要 \(count) 字节，只剩 \(remaining)")
        }
        let start = index
        index += count
        return Data(bytes[start..<index])
    }

    mutating func vec8(_ what: String) throws -> Data {
        let length = Int(try u8(what))
        return try take(length, what)
    }

    mutating func vec16(_ what: String) throws -> Data {
        let length = Int(try u16(what))
        return try take(length, what)
    }
}

// MARK: - 密码套件与哈希

/// 本实现支持的两个 TLS 1.3 套件。
private enum TLSCipherSuite: UInt16 {
    case aes128GcmSha256 = 0x1301
    case aes256GcmSha384 = 0x1302

    /// AEAD 密钥长度（AES-128 / AES-256）。
    var keyLength: Int {
        switch self {
        case .aes128GcmSha256: return 16
        case .aes256GcmSha384: return 32
        }
    }

    /// 该套件绑定的哈希（同时决定 HKDF、Finished、binder 的长度）。
    var hash: TLSHashAlgorithm {
        switch self {
        case .aes128GcmSha256: return .sha256
        case .aes256GcmSha384: return .sha384
        }
    }

    /// ClientHello 里 offer 的顺序：SHA-256 套件优先（与 PSK 的哈希绑定一致）。
    static let offered: [TLSCipherSuite] = [.aes128GcmSha256, .aes256GcmSha384]
}

/// TLS 1.3 只用到 SHA-256 / SHA-384 两种哈希。
///
/// 注意：这里**不复用** `RSDCrypto.hkdfSha512`。TLS 1.3 的 HKDF 必须与套件的哈希一致，
/// 用 SHA-512 派生出来的密钥和 Finished 一定对不上。
private enum TLSHashAlgorithm {

    case sha256
    case sha384

    var length: Int {
        switch self {
        case .sha256: return 32
        case .sha384: return 48
        }
    }

    /// HKDF-Extract 的零 salt 长度就是 Hash.length（RFC 8446 §7.1）。
    var zeros: Data { Data(repeating: 0, count: length) }

    /// Transcript-Hash("") —— 空消息的哈希，用于 "derived" / "ext binder" 的 context。
    var emptyTranscriptHash: Data { digest(Data()) }

    func digest(_ data: Data) -> Data {
        switch self {
        case .sha256: return Data(SHA256.hash(data: data))
        case .sha384: return Data(SHA384.hash(data: data))
        }
    }

    func hmac(key: Data, message: Data) -> Data {
        switch self {
        case .sha256:
            return Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
        case .sha384:
            return Data(HMAC<SHA384>.authenticationCode(for: message, using: SymmetricKey(data: key)))
        }
    }

    /// HKDF-Extract(salt, IKM) → PRK 原始字节。
    func extract(salt: Data, ikm: Data) -> Data {
        switch self {
        case .sha256:
            let prk = HKDF<SHA256>.extract(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: salt
            )
            return prk.withUnsafeBytes { Data($0) }
        case .sha384:
            let prk = HKDF<SHA384>.extract(
                inputKeyMaterial: SymmetricKey(data: ikm),
                salt: salt
            )
            return prk.withUnsafeBytes { Data($0) }
        }
    }

    /// HKDF-Expand(PRK, info, L)。
    func expand(prk: Data, info: Data, length: Int) -> Data {
        switch self {
        case .sha256:
            let out = HKDF<SHA256>.expand(
                pseudoRandomKey: SymmetricKey(data: prk),
                info: info,
                outputByteCount: length
            )
            return out.withUnsafeBytes { Data($0) }
        case .sha384:
            let out = HKDF<SHA384>.expand(
                pseudoRandomKey: SymmetricKey(data: prk),
                info: info,
                outputByteCount: length
            )
            return out.withUnsafeBytes { Data($0) }
        }
    }

    /// HKDF-Expand-Label(Secret, Label, Context, Length)（RFC 8446 §7.1）
    ///
    /// ```
    /// struct {
    ///     uint16 length = Length;
    ///     opaque label<7..255> = "tls13 " + Label;
    ///     opaque context<0..255> = Context;
    /// } HkdfLabel;
    /// ```
    func expandLabel(secret: Data, label: String, context: Data, length: Int) -> Data {
        let fullLabel = Data("tls13 ".utf8) + Data(label.utf8)
        var info = Data()
        info.append(TLSWire.u16(UInt16(truncatingIfNeeded: length)))
        info.append(UInt8(truncatingIfNeeded: fullLabel.count))
        info.append(fullLabel)
        info.append(UInt8(truncatingIfNeeded: context.count))
        info.append(context)
        return expand(prk: secret, info: info, length: length)
    }

    /// Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label(Secret, Label,
    /// Transcript-Hash(Messages), Hash.length)。`transcript` 传**原始**握手字节，
    /// 内部负责求哈希。
    func deriveSecret(secret: Data, label: String, transcript: Data) -> Data {
        expandLabel(secret: secret, label: label, context: digest(transcript), length: length)
    }

    /// finished_key = HKDF-Expand-Label(base_key, "finished", "", Hash.length)
    func finishedKey(_ baseKey: Data) -> Data {
        expandLabel(secret: baseKey, label: "finished", context: Data(), length: length)
    }
}

// MARK: - 记录层保护

/// 一个方向上的记录保护状态：traffic secret + key + iv + 写/读序列号。
///
/// 序列号必须严格单调，nonce = iv XOR 序列号（序列号右对齐进 12 字节）。
private final class TLSRecordProtection {

    let cipher: TLSCipherSuite
    let hash: TLSHashAlgorithm

    /// 当前这一代 traffic secret。KeyUpdate 时被替换成下一代。
    private(set) var trafficSecret: Data
    private var key: Data
    private var iv: Data
    /// 本方向已使用过的记录数，也是下一个 nonce 的序列号。
    private(set) var sequence: UInt64 = 0

    init(cipher: TLSCipherSuite, hash: TLSHashAlgorithm, trafficSecret: Data) {
        self.cipher = cipher
        self.hash = hash
        self.trafficSecret = trafficSecret
        // key = HKDF-Expand-Label(secret, "key", "", key_length)
        self.key = hash.expandLabel(
            secret: trafficSecret,
            label: "key",
            context: Data(),
            length: cipher.keyLength
        )
        // iv = HKDF-Expand-Label(secret, "iv", "", 12)
        self.iv = hash.expandLabel(
            secret: trafficSecret,
            label: "iv",
            context: Data(),
            length: 12
        )
    }

    /// RFC 8446 §7.2 KeyUpdate：
    /// `secret_{N+1} = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length)`
    /// 换钥匙后序列号清零。
    func updateTrafficSecret() {
        let next = hash.expandLabel(
            secret: trafficSecret,
            label: "traffic upd",
            context: Data(),
            length: hash.length
        )
        trafficSecret = next
        key = hash.expandLabel(secret: next, label: "key", context: Data(), length: cipher.keyLength)
        iv = hash.expandLabel(secret: next, label: "iv", context: Data(), length: 12)
        sequence = 0
    }

    /// nonce = iv XOR (序列号右对齐到 8 字节大端)
    private func nextNonce() throws -> Data {
        var nonce = [UInt8](iv)
        guard nonce.count == 12 else {
            throw TLSPSKError.internalFailure("记录层 iv 长度不是 12")
        }
        var seq = sequence.bigEndian
        withUnsafeBytes(of: &seq) { raw in
            for (offset, byte) in raw.enumerated() {
                nonce[4 + offset] ^= byte
            }
        }
        return Data(nonce)
    }

    /// 加密一条记录，返回完整的外层记录（含 5 字节头）。
    func seal(content: Data, contentType: UInt8) throws -> Data {
        // TLSInnerPlaintext = content || content_type（本实现不补零：补零只是为了隐藏长度，
        // 对 RSD 没有收益，不补零更省字节且完全合法）。
        var inner = content
        inner.append(contentType)

        // AAD 是外层记录头，长度字段按「密文 = inner + 16 字节 tag」算。
        let header = TLSWire.recordHeader(type: 23, length: inner.count + 16)
        do {
            let box = try AES.GCM.seal(
                inner,
                using: SymmetricKey(data: key),
                nonce: try AES.GCM.Nonce(data: try nextNonce()),
                authenticating: header
            )
            sequence &+= 1
            return header + box.ciphertext + box.tag
        } catch let error as TLSPSKError {
            throw error
        } catch {
            throw TLSPSKError.internalFailure("记录加密失败：\(error)")
        }
    }

    /// 解密一条记录。`header` 必须是收到的那 5 字节原始头（作为 AAD）。
    func open(header: Data, ciphertext: Data) throws -> (type: UInt8, content: Data) {
        guard ciphertext.count >= 16 else {
            throw TLSPSKError.decryptFailed("密文只有 \(ciphertext.count) 字节，放不下 16 字节 tag")
        }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: try nextNonce()),
                ciphertext: Data(ciphertext.dropLast(16)),
                tag: Data(ciphertext.suffix(16))
            )
            let inner = try AES.GCM.open(
                box,
                using: SymmetricKey(data: key),
                authenticating: header
            )
            sequence &+= 1
            return try TLSWire.splitInnerPlaintext(inner)
        } catch let error as TLSPSKError {
            throw error
        } catch {
            throw TLSPSKError.decryptFailed("AEAD 校验失败（序列号 \(sequence)，本方向密钥可能不同步）")
        }
    }
}

// MARK: - 内部小工具

/// 一个很小的事务锁，用来让写路径（以及读路径里回 KeyUpdate）串行化。
///
/// 为什么不用 actor：actor 是**可重入**的，方法内部 await 时另一个调用能进来，起不到互斥
/// 作用；也不该用 withCheckedThrowingContinuation 包一个信号量后在持锁状态下 await 写——
/// 这里只在锁内做同步的「加密并拼帧」，最后的 `writeAll` 也放在锁内（它内部按
/// streamMaxChunk 切块，顺序必须与序列号一致）。
private final class TLSAsyncLock: @unchecked Sendable {

    private let lock = NSLock()
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        // NSLock 在 async 上下文里直接调用会触发
        // "unavailable from asynchronous contexts"（Swift 6 模式下是硬错误），
        // 所以把加锁动作全部收进同步闭包里。
        //
        // 注意这里是「一次持锁内完成 检查 + 入队」：如果先单独判断 bool、再 await 入队，
        // 中间这个窗口里 release() 可能看到空队列而把 busy 置回 false，造成丢唤醒死锁。
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            // withCheckedContinuation 的 body 是同步执行的，可以在锁内直接 append。
            lock.lock()
            if !busy {
                busy = true
                lock.unlock()
                continuation.resume()
                return
            }
            waiters.append(continuation)
            lock.unlock()
        }
    }

    func release() {
        lock.lock()
        if waiters.isEmpty {
            busy = false
            lock.unlock()
        } else {
            let next = waiters.removeFirst()
            lock.unlock()
            next.resume()
        }
    }
}

/// 握手结果的一次性信箱。只写一次，超时与正常完成谁先写谁生效。
private final class TLSHandshakeOutcome: @unchecked Sendable {

    private let lock = NSLock()
    private var value: Result<Void, Error>?

    func setIfAbsent(_ result: Result<Void, Error>) {
        lock.lock()
        if value == nil { value = result }
        lock.unlock()
    }

    func take() -> Result<Void, Error>? {
        lock.lock()
        let current = value
        value = nil
        lock.unlock()
        return current
    }
}

// MARK: - 客户端

/// 最小 TLS 1.3 客户端：只做外部 PSK + psk_dhe_ke。
///
/// 典型的用法：
/// ```
/// let tls = TLSPSKClient(stream: stream, configuration: .init(identity: id, preSharedKey: psk))
/// try await tls.handshake()
/// try await tls.write(payload)
/// while let data = try await tls.read(max: 65536) { ... }
/// await tls.close()
/// ```
final class TLSPSKClient: @unchecked Sendable {

    struct Configuration {
        /// PSK identity（外部 PSK 的标签，不是密钥本身）。
        var identity: Data
        /// 预共享密钥，32 字节。
        var preSharedKey: Data
        /// 仅用于 SNI，可为 nil。
        var serverName: String? = nil
        /// 握手总期限（秒）。
        var handshakeTimeout: TimeInterval = 10
    }

    // MARK: 常量

    /// PSK 绑定的哈希。按 RFC 8446 §4.2.11，PSK 的哈希必须与被选套件的哈希一致；
    /// 外部 PSK 是双方约定的，这里按 SHA-256 绑定（对应 0x1301）。若对端只能用 SHA-384
    /// 套件，把这里改成 `.sha384`，并确保 PSK 也是 SHA-384 语义的那一把。
    private static let pskHash: TLSHashAlgorithm = .sha256

    /// TLS 明文分片上限 2^14。
    private static let maxPlaintext = 16384
    /// 允许接收的密文上限：2^14 + 256（多出来的 256 给 content_type 与填充）。
    private static let maxCiphertext = 16384 + 256
    /// 单个密钥允许的记录数上限。AES-GCM 的规范上限是 2^24.5，这里取保守的 2^24，
    /// 触顶前先主动发 KeyUpdate。
    private static let maxRecordsPerKey: UInt64 = 1 << 24

    // MARK: 握手消息类型

    private enum HandshakeType {
        static let clientHello: UInt8 = 1
        static let serverHello: UInt8 = 2
        static let newSessionTicket: UInt8 = 4
        static let encryptedExtensions: UInt8 = 8
        static let certificate: UInt8 = 11
        static let certificateVerify: UInt8 = 15
        static let finished: UInt8 = 20
        static let keyUpdate: UInt8 = 24
    }

    // MARK: 内容类型

    private enum ContentType {
        static let changeCipherSpec: UInt8 = 20
        static let alert: UInt8 = 21
        static let handshake: UInt8 = 22
        static let applicationData: UInt8 = 23
    }

    // MARK: 扩展类型

    private enum ExtensionType {
        static let serverName: UInt16 = 0x0000
        static let supportedGroups: UInt16 = 0x000a
        static let preSharedKey: UInt16 = 0x0029
        static let supportedVersions: UInt16 = 0x002b
        static let pskKeyExchangeModes: UInt16 = 0x002d
        static let keyShare: UInt16 = 0x0033
    }

    /// HelloRetryRequest 的魔法 random 值（RFC 8446 §4.1.3）。
    private static let helloRetryRequestRandom = Data([
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ])

    /// x25519 的 NamedGroup 编号。
    private static let groupX25519: UInt16 = 0x001d

    // MARK: 状态

    private let stream: ByteStream
    private let configuration: Configuration
    private let reader: BufferedReader

    private let readLock = TLSAsyncLock()
    private let writeLock = TLSAsyncLock()

    /// 握手阶段逐条累积的完整握手消息（含 4 字节头），Finished 校验用。
    private var transcript = Data()
    /// 已收到但还没拼成完整握手消息的字节（处理记录分片）。
    private var handshakeBuffer = Data()
    /// 已解密但还没被 read(max:) 取走的应用数据。
    private var readBuffer = Data()

    private var readProtection: TLSRecordProtection?
    private var writeProtection: TLSRecordProtection?
    private var suite: TLSCipherSuite?
    private var hash: TLSHashAlgorithm?
    private var handshakeDone = false
    private var closed = false

    // MARK: 初始化

    init(stream: ByteStream, configuration: Configuration) {
        self.stream = stream
        self.configuration = configuration
        self.reader = BufferedReader(stream)
    }

    // MARK: 公开 API

    /// 完成 TLS 1.3 握手（ClientHello → … → Finished）。
    ///
    /// 整体带 `configuration.handshakeTimeout` 的超时：超时或任何握手失败都会关闭底层流，
    /// 因为此时连接状态已经不可恢复。
    func handshake() async throws {
        guard !handshakeDone else { throw TLSPSKError.alreadyHandshaken }
        do {
            try await runHandshakeWithTimeout()
            handshakeDone = true
        } catch {
            closed = true
            await stream.close()
            throw error
        }
    }

    /// 读取解密后的应用数据。返回 nil 表示对端干净地关闭了连接（记录边界上的 EOF）。
    func read(max: Int) async throws -> Data? {
        guard max > 0 else { throw TLSPSKError.invalidReadSize }
        guard handshakeDone else { throw TLSPSKError.handshakeIncomplete("read") }
        if closed, readBuffer.isEmpty { return nil }

        await readLock.acquire()
        defer { readLock.release() }

        while readBuffer.isEmpty {
            guard let record = try await readInboundRecord() else {
                closed = true
                return nil
            }
            switch record.type {
            case ContentType.applicationData:
                readBuffer.append(record.content)
            case ContentType.handshake:
                // post-handshake：NewSessionTicket / KeyUpdate，可能有分片。
                handshakeBuffer.append(record.content)
                try await drainPostHandshakeMessages()
            case ContentType.alert:
                // close_notify(0) 是对端「正常收尾」的信号，按 EOF 处理（返回 nil），
                // 其它 alert 才当错误抛出并带上 RFC 8446 §6.2 的名字。
                if record.content.count >= 2, [UInt8](record.content)[1] == 0 {
                    closed = true
                    return nil
                }
                throw Self.alertError(from: record.content, trace: inboundTraceSummary)
            case ContentType.changeCipherSpec:
                // 部分中间件兼容实现会插入明文 CCS，按 RFC 8446 §5 静默丢弃。
                continue
            default:
                throw TLSPSKError.unexpectedRecord(type: record.type, phase: "应用数据阶段")
            }
        }

        let take = min(max, readBuffer.count)
        let out = Data(readBuffer.prefix(take))
        readBuffer.removeFirst(take)
        return out
    }

    /// 加密并发送应用数据。会按 2^14 分片，每片一条记录。
    func write(_ data: Data) async throws {
        guard handshakeDone else { throw TLSPSKError.handshakeIncomplete("write") }
        guard !data.isEmpty else { return }

        await writeLock.acquire()
        defer { writeLock.release() }

        var offset = 0
        while offset < data.count {
            guard let protection = writeProtection else {
                throw TLSPSKError.internalFailure("写密钥缺失")
            }
            // 记录数触顶前主动换钥匙，避免超出 AES-GCM 的序列号安全上限。
            if protection.sequence >= Self.maxRecordsPerKey {
                try await sendKeyUpdateLocked(requestUpdate: false)
            }
            let end = min(offset + Self.maxPlaintext, data.count)
            let chunk = Data(data[data.startIndex + offset ..< data.startIndex + end])
            try await sendProtectedRecord(
                chunk,
                contentType: ContentType.applicationData,
                protection: protection
            )
            offset = end
        }
    }

    /// 关闭连接：尽力发一条 close_notify alert，然后关底层流。
    func close() async {
        if !closed, handshakeDone, let protection = writeProtection {
            closed = true
            await writeLock.acquire()
            let alert = Data([1, 0]) // level = warning(1), description = close_notify(0)
            try? await sendProtectedRecord(
                alert,
                contentType: ContentType.alert,
                protection: protection
            )
            writeLock.release()
        }
        closed = true
        await stream.close()
    }

    // MARK: 超时包装

    /// 给整段握手加期限。
    ///
    /// 这里**不能**用 `withThrowingTaskGroup` 让「握手任务」和「定时器任务」赛跑：group 退出
    /// 时会隐式等待全部子任务，而我们的握手最终阻塞在 `ByteStream.read` 的 continuation 上，
    /// 不理会 `Task.cancel()`，于是超时永远不生效。正确做法是把握手放进**非结构化** Task，
    /// 用 AsyncStream 通知完成，再和 deadline 赛跑；超时分支先 `await stream.close()`
    /// 让挂住的读自己以 EOF 退出，然后立刻抛错返回。
    private func runHandshakeWithTimeout() async throws {
        let seconds = configuration.handshakeTimeout
        guard seconds.isFinite, seconds > 0 else {
            throw TLSPSKError.invalidConfiguration("handshakeTimeout 必须是正数（当前 \(seconds)）")
        }
        // 防溢出：上限 1 天。
        let nanoseconds = UInt64(min(seconds, 86_400) * 1_000_000_000)

        let outcome = TLSHandshakeOutcome()
        let (signals, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(4))

        let handshakeTask = Task { [self] in
            do {
                try await performHandshake()
                outcome.setIfAbsent(.success(()))
            } catch {
                outcome.setIfAbsent(.failure(error))
            }
            continuation.yield(())
            continuation.finish()
        }

        let deadlineTask = Task {
            do {
                try await Task.sleep(nanoseconds: nanoseconds)
            } catch {
                return // 正常完成侧已经取胜，定时器被取消
            }
            outcome.setIfAbsent(.failure(TLSPSKError.handshakeTimeout(seconds)))
            continuation.yield(())
            continuation.finish()
        }

        for await _ in signals { break }
        deadlineTask.cancel()
        handshakeTask.cancel()

        guard let result = outcome.take() else {
            // 走到这里只可能是超时分支先 yield；关流让挂住的读退出。
            await stream.close()
            throw TLSPSKError.handshakeTimeout(seconds)
        }
        switch result {
        case .success:
            return
        case .failure(let error):
            throw error
        }
    }

    // MARK: 握手主流程

    private func performHandshake() async throws {
        // ---- 0. 配置校验 ----
        guard configuration.preSharedKey.count == 32 else {
            throw TLSPSKError.invalidConfiguration(
                "preSharedKey 必须是 32 字节，实际 \(configuration.preSharedKey.count) 字节"
            )
        }
        // identity 在这里**原样透传**，不做「必须非空」的本地拦截。
        //
        // 理由：RFC 8446 的 PskIdentity.identity 声明是 <1..2^16-1>（至少 1 字节），但
        // 外部 PSK 的 identity 是**对端实现**约定出来的标签，个别栈就用空 identity。本地
        // 抢先报「配置无效」会把本该由设备给出的线级答案（unknown_psk_identity 之类）
        // 挡住，反而更难校准。identity 传错时对端的行为是确定的：通常回
        // unknown_psk_identity(115) / illegal_parameter(47)，错误描述里会带 alert 名字。
        guard configuration.identity.count <= 0xFFFF else {
            throw TLSPSKError.invalidConfiguration(
                "identity 超过 65535 字节（\(configuration.identity.count)）"
            )
        }

        let pskHash = Self.pskHash

        // ---- 1. 生成 (EC)DHE 材料 ----
        let keyPair = Curve25519.KeyAgreement.PrivateKey()
        let clientPublicKey = keyPair.publicKey.rawRepresentation
        let sessionID = Self.secureRandom(32)
        let clientRandom = Self.secureRandom(32)

        // ---- 2. ClientHello（先按「binder 已存在」的长度写好，最后再补 binder 字节）----
        let hello = try buildClientHello(
            clientRandom: clientRandom,
            sessionID: sessionID,
            clientKeyShare: clientPublicKey,
            pskHash: pskHash
        )

        // ---- 3. 算 binder ----
        //
        // early_secret  = HKDF-Extract(salt = 0, ikm = PSK)
        // binder_key    = Derive-Secret(early_secret, "ext binder", "")
        // finished_key  = HKDF-Expand-Label(binder_key, "finished", "", Hash.length)
        // binder        = HMAC(finished_key, Transcript-Hash(Truncate(ClientHello)))
        let earlySecret = pskHash.extract(salt: pskHash.zeros, ikm: configuration.preSharedKey)
        let binderKey = pskHash.deriveSecret(
            secret: earlySecret,
            label: "ext binder", // 外部 PSK 用 "ext binder"；恢复 PSK 才是 "res binder"
            transcript: Data()
        )
        let binderFinishedKey = pskHash.finishedKey(binderKey)
        let truncatedTranscriptHash = pskHash.digest(hello.prefix)
        let binder = pskHash.hmac(key: binderFinishedKey, message: truncatedTranscriptHash)

        var clientHello = hello.prefix
        clientHello.append(TLSWire.u8(UInt8(truncatingIfNeeded: binder.count)))
        clientHello.append(binder)
        guard clientHello.count == hello.fullLength else {
            throw TLSPSKError.internalFailure(
                "ClientHello 长度不变量被破坏：拼出的 \(clientHello.count) != 预算的 \(hello.fullLength)"
            )
        }

        transcript.append(clientHello)
        try await sendPlaintextRecord(clientHello, type: ContentType.handshake)

        // 【中间件兼容开关，默认关闭】按文件头的第 5 条：本实现不发 dummy CCS。
        // 若真机在 ClientHello 之后毫无响应地卡住，把下面这行打开再试一次，用来排除
        // 「对端要求兼容模式收尾」的少见情况（记录内容就是一个字节 0x01）：
        //   try await sendPlaintextRecord(Data([0x01]), type: ContentType.changeCipherSpec)


        // ---- 4. ServerHello ----
        let serverHelloMessage = try await nextHandshakeMessage()
        let parsed = try Self.parseServerHello(
            serverHelloMessage,
            expectedSessionID: sessionID,
            pskHash: pskHash
        )
        transcript.append(serverHelloMessage)

        let selectedSuite = parsed.cipherSuite
        let selectedHash = selectedSuite.hash
        suite = selectedSuite
        hash = selectedHash

        // ---- 5. (EC)DHE 共享密钥 ----
        let peerPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            peerPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: parsed.keyShare)
        } catch {
            throw TLSPSKError.badKeyShare("对端 x25519 公钥无法解析：\(error)")
        }
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try keyPair.sharedSecretFromKeyAgreement(with: peerPublicKey)
        } catch {
            throw TLSPSKError.badKeyShare("X25519 协商失败：\(error)")
        }
        let ecdheSecret = sharedSecret.withUnsafeBytes { Data($0) }
        guard ecdheSecret.count == 32 else {
            throw TLSPSKError.badKeyShare("X25519 共享密钥长度 \(ecdheSecret.count)，期望 32")
        }
        // 全零说明对端公钥是低阶点，必须拒绝（RFC 8446 §7.4.2）。
        guard ecdheSecret.contains(where: { $0 != 0 }) else {
            throw TLSPSKError.badKeyShare("X25519 协商得到全零共享密钥（对端公钥是低阶点）")
        }

        // ---- 6. 握手密钥 ----
        //
        // early_secret   = HKDF-Extract(0, PSK)
        // derived        = Derive-Secret(early_secret, "derived", "")
        // handshake_secret = HKDF-Extract(derived, ECDHE)   ← PSK 与 ECDHE 都参与（psk_dhe_ke）
        // c hs traffic   = Derive-Secret(handshake_secret, "c hs traffic", CH..SH)
        // s hs traffic   = Derive-Secret(handshake_secret, "s hs traffic", CH..SH)
        let earlyForSchedule = pskHash.extract(salt: pskHash.zeros, ikm: configuration.preSharedKey)
        let derivedFromEarly = selectedHash.deriveSecret(
            secret: earlyForSchedule,
            label: "derived",
            transcript: Data()
        )
        let handshakeSecret = selectedHash.extract(salt: derivedFromEarly, ikm: ecdheSecret)

        let clientHandshakeTraffic = selectedHash.deriveSecret(
            secret: handshakeSecret,
            label: "c hs traffic",
            transcript: transcript
        )
        let serverHandshakeTraffic = selectedHash.deriveSecret(
            secret: handshakeSecret,
            label: "s hs traffic",
            transcript: transcript
        )

        readProtection = TLSRecordProtection(
            cipher: selectedSuite,
            hash: selectedHash,
            trafficSecret: serverHandshakeTraffic
        )
        writeProtection = TLSRecordProtection(
            cipher: selectedSuite,
            hash: selectedHash,
            trafficSecret: clientHandshakeTraffic
        )

        // ---- 7. EncryptedExtensions ----
        let encryptedExtensions = try await nextHandshakeMessage()
        let eeType = encryptedExtensions[encryptedExtensions.startIndex]
        guard eeType == HandshakeType.encryptedExtensions else {
            throw TLSPSKError.handshakeOrderViolation(
                expected: "EncryptedExtensions",
                got: eeType
            )
        }
        try Self.validateEncryptedExtensions(encryptedExtensions)
        transcript.append(encryptedExtensions)

        // ---- 8. 校验服务端 Finished ----
        let serverFinished = try await nextHandshakeMessage()
        let finishedType = serverFinished[serverFinished.startIndex]
        guard finishedType == HandshakeType.finished else {
            if finishedType == HandshakeType.certificate || finishedType == HandshakeType.certificateVerify {
                throw TLSPSKError.handshakeOrderViolation(
                    expected: "Finished（纯 PSK 不应出现证书消息）",
                    got: finishedType
                )
            }
            throw TLSPSKError.handshakeOrderViolation(expected: "Finished", got: finishedType)
        }
        let serverVerifyData = Data(serverFinished.dropFirst(4))
        let expectedServerVerify = selectedHash.hmac(
            key: selectedHash.finishedKey(serverHandshakeTraffic),
            message: selectedHash.digest(transcript)
        )
        guard serverVerifyData.count == selectedHash.length else {
            throw TLSPSKError.finishedMismatch(
                "服务端 verify_data 长度 \(serverVerifyData.count)（期望 \(selectedHash.length)）"
            )
        }
        guard Bytes.equalConstantTime(serverVerifyData, expectedServerVerify) else {
            throw TLSPSKError.finishedMismatch("服务端")
        }
        transcript.append(serverFinished)

        // ---- 9. 应用流量密钥 ----
        //
        // derived2 = Derive-Secret(handshake_secret, "derived", "")
        // master_secret = HKDF-Extract(derived2, 0)
        // c ap traffic = Derive-Secret(master_secret, "c ap traffic", CH..server Finished)
        // s ap traffic = Derive-Secret(master_secret, "s ap traffic", CH..server Finished)
        let derivedFromHandshake = selectedHash.deriveSecret(
            secret: handshakeSecret,
            label: "derived",
            transcript: Data()
        )
        let masterSecret = selectedHash.extract(salt: derivedFromHandshake, ikm: selectedHash.zeros)

        let clientAppTraffic = selectedHash.deriveSecret(
            secret: masterSecret,
            label: "c ap traffic",
            transcript: transcript
        )
        let serverAppTraffic = selectedHash.deriveSecret(
            secret: masterSecret,
            label: "s ap traffic",
            transcript: transcript
        )

        // 服务端 Finished 一发出就可能马上发应用数据（例如 NewSessionTicket），所以读方向
        // 立刻切到 s ap traffic。
        readProtection = TLSRecordProtection(
            cipher: selectedSuite,
            hash: selectedHash,
            trafficSecret: serverAppTraffic
        )

        // ---- 10. 发送客户端 Finished（用 c hs traffic 加密）----
        let clientVerifyData = selectedHash.hmac(
            key: selectedHash.finishedKey(clientHandshakeTraffic),
            message: selectedHash.digest(transcript)
        )
        guard clientVerifyData.count == selectedHash.length else {
            throw TLSPSKError.internalFailure("客户端 verify_data 长度异常")
        }
        let clientFinished = TLSWire.handshakeMessage(
            type: HandshakeType.finished,
            body: clientVerifyData
        )
        if let protection = writeProtection {
            try await sendProtectedRecord(
                clientFinished,
                contentType: ContentType.handshake,
                protection: protection
            )
        } else {
            throw TLSPSKError.internalFailure("握手写密钥缺失")
        }

        // 发出 Finished 之后，客户端后续记录一律用 c ap traffic。
        writeProtection = TLSRecordProtection(
            cipher: selectedSuite,
            hash: selectedHash,
            trafficSecret: clientAppTraffic
        )

        // 握手结束：这里的 transcript 已经不需要再累积（不做恢复，也不校验 KeyUpdate 的
        // transcript），但保留它没有副作用，方便调试时打印。
        transcript.removeAll(keepingCapacity: true)
    }

    // MARK: ClientHello 构造

    /// 构造 ClientHello 的「binders 条目之前」部分。
    ///
    /// 返回的 `prefix` 满足 RFC 8446 §4.2.11.2 对 Truncate(ClientHello) 的定义：
    /// **所有长度字段都按真实 binder 存在来写**（扩展区总长、pre_shared_key 扩展长度、
    /// binders 向量长度），但字节恰好停在 binders 的总长度字段之后。binder 自身由调用方
    /// 追加，追加后总长度必须等于 `fullLength`。
    private struct ClientHelloPlan {
        let prefix: Data
        let fullLength: Int
    }

    private func buildClientHello(
        clientRandom: Data,
        sessionID: Data,
        clientKeyShare: Data,
        pskHash: TLSHashAlgorithm
    ) throws -> ClientHelloPlan {
        guard clientRandom.count == 32, sessionID.count == 32 else {
            throw TLSPSKError.internalFailure("random / session_id 长度必须是 32")
        }
        guard clientKeyShare.count == 32 else {
            throw TLSPSKError.internalFailure("x25519 公钥长度必须是 32")
        }

        var extensions: [Data] = []

        // （1）server_name —— 只用于 SNI，可空。必须是第一个（惯例，且 RFC 没禁止）。
        if let serverName = configuration.serverName, !serverName.isEmpty {
            let host = Data(serverName.utf8)
            guard host.count <= 0xFFFF else {
                throw TLSPSKError.invalidConfiguration("serverName 太长")
            }
            // ServerNameList: name_type(1)=host_name(0) || host_name<1..2^16-1>
            let list = TLSWire.u8(0) + TLSWire.vec16(host)
            extensions.append(TLSWire.ext(ExtensionType.serverName, TLSWire.vec16(list)))
        }

        // （2）supported_versions = [ TLS 1.3 (0x0304) ]
        extensions.append(
            TLSWire.ext(ExtensionType.supportedVersions, TLSWire.vec8(TLSWire.u16(0x0304)))
        )

        // （3）supported_groups = [ x25519 (0x001d) ]
        extensions.append(
            TLSWire.ext(ExtensionType.supportedGroups, TLSWire.vec16(TLSWire.u16(Self.groupX25519)))
        )

        // （4）key_share = [ KeyShareEntry(x25519, 32 字节公钥) ]
        let keyShareEntry = TLSWire.u16(Self.groupX25519) + TLSWire.vec16(clientKeyShare)
        extensions.append(TLSWire.ext(ExtensionType.keyShare, TLSWire.vec16(keyShareEntry)))

        // （5）psk_key_exchange_modes = [ psk_dhe_ke(1) ]
        //     只声明 psk_dhe_ke：PSK 与 ECDHE 都参与派生，提供前向保密。
        extensions.append(
            TLSWire.ext(ExtensionType.pskKeyExchangeModes, TLSWire.vec8(TLSWire.u8(1)))
        )

        // （6）pre_shared_key —— 必须是**最后一个扩展**（RFC 8446 §4.2.11）。
        //
        // OfferedPsks:
        //   identities<7..2^16-1>： identity<1..2^16-1> || obfuscated_ticket_age(4)
        //   binders<33..2^16-1>：   PskBinderEntry<32..255> 的向量
        //
        // 外部 PSK 的 obfuscated_ticket_age 固定写 0（我们没有 ticket，也没有需要混淆的
        // ticket_age）。
        let identity = configuration.identity
        let identities = TLSWire.vec16(identity) + TLSWire.u32(0)
        let binderLength = pskHash.length
        let bindersTotalLength = 1 + binderLength // u8 长度前缀 + binder 本体

        // pre_shared_key 的扩展体 = identities<vec16> + binders<vec16 的长度字段> [+ binder]
        // 这里的 pskBodyLength 已经是「binder 存在时」的真实长度。
        let pskBodyLength = TLSWire.vec16(identities).count + 2 + bindersTotalLength
        guard pskBodyLength <= 0xFFFF else {
            throw TLSPSKError.invalidConfiguration("pre_shared_key 扩展过长（identity 太大）")
        }
        var pskExtensionPrefix = Data()
        pskExtensionPrefix.append(TLSWire.u16(ExtensionType.preSharedKey))
        pskExtensionPrefix.append(TLSWire.u16(UInt16(pskBodyLength)))
        pskExtensionPrefix.append(TLSWire.vec16(identities))
        pskExtensionPrefix.append(TLSWire.u16(UInt16(bindersTotalLength)))
        // 到这里为止正好停在 binders 条目之前 —— 这就是 Truncate 的位置。
        extensions.append(pskExtensionPrefix)

        // ClientHello:
        //   legacy_version(2)=0x0303 || random(32) || legacy_session_id<0..32>
        //   || cipher_suites<2..2^16-2> || legacy_compression_methods<1..2^8-1>
        //   || extensions<8..2^16-1>
        var cipherSuites = Data()
        for offered in TLSCipherSuite.offered {
            cipherSuites.append(TLSWire.u16(offered.rawValue))
        }

        var body = Data()
        body.append(TLSWire.u16(0x0303)) // legacy_version，TLS 1.3 里固定 0x0303
        body.append(clientRandom)
        body.append(TLSWire.vec8(sessionID)) // legacy_session_id：固定 32 字节
        body.append(TLSWire.vec16(cipherSuites))
        body.append(TLSWire.vec8(TLSWire.u8(0))) // legacy_compression_methods = [ null(0) ]

        // 扩展区的总长度同样必须按「binder 已经存在」来计算：此刻 extensions 里只有 binder
        // 的**长度字段**，binder 本体的 bindersTotalLength 个字节是调用方之后才补上的。
        // 少算这一段会让服务器的 ClientHello 解析直接错位（RFC 8446 §4.2.11.2 明确要求
        // 「including the overall length, the length of the extensions block, and the
        // length of the pre_shared_key extension 都按 binders 存在来写」）。
        let joinedExtensions = TLSWire.join(extensions)
        let extensionsLength = joinedExtensions.count + bindersTotalLength
        guard extensionsLength <= 0xFFFF else {
            throw TLSPSKError.internalFailure("ClientHello 扩展区超过 65535 字节")
        }
        body.append(TLSWire.u16(UInt16(extensionsLength)))
        body.append(joinedExtensions)

        // 握手头里的长度必须按「binder 存在」写，所以是 body + binder 条目长度。
        let fullBodyLength = body.count + bindersTotalLength
        guard fullBodyLength <= 0xFF_FFFF else {
            throw TLSPSKError.internalFailure("ClientHello 超过 2^24-1 字节")
        }
        var prefix = Data()
        prefix.append(TLSWire.u8(HandshakeType.clientHello))
        prefix.append(TLSWire.u24(fullBodyLength))
        prefix.append(body)

        return ClientHelloPlan(prefix: prefix, fullLength: 4 + fullBodyLength)
    }

    // MARK: ServerHello 解析

    private struct ParsedServerHello {
        let cipherSuite: TLSCipherSuite
        let keyShare: Data
    }

    private struct ParsedExtension {
        let type: UInt16
        let body: Data
    }

    private static func parseServerHello(
        _ message: Data,
        expectedSessionID: Data,
        pskHash: TLSHashAlgorithm
    ) throws -> ParsedServerHello {
        var outer = TLSReader(message)
        let type = try outer.u8("ServerHello 类型")
        guard type == HandshakeType.serverHello else {
            throw TLSPSKError.handshakeOrderViolation(expected: "ServerHello", got: type)
        }
        let bodyLength = try outer.u24("ServerHello 长度")
        let body = try outer.take(bodyLength, "ServerHello 主体")
        guard outer.isAtEnd else {
            throw TLSPSKError.malformed("ServerHello 之后还有 \(outer.remaining) 字节")
        }

        var reader = TLSReader(body)
        let legacyVersion = try reader.u16("ServerHello.legacy_version")
        guard legacyVersion == 0x0303 else {
            throw TLSPSKError.unsupportedVersion(legacyVersion)
        }
        let serverRandom = try reader.take(32, "ServerHello.random")
        // HelloRetryRequest 复用了 ServerHello 的结构，靠魔法 random 区分。
        if serverRandom == helloRetryRequestRandom {
            throw TLSPSKError.helloRetryRequestUnsupported
        }
        let echoedSessionID = try reader.vec8("ServerHello.legacy_session_id_echo")
        guard echoedSessionID == expectedSessionID else {
            throw TLSPSKError.malformed("ServerHello 回显的 legacy_session_id 与我们发送的不一致")
        }
        let suiteRaw = try reader.u16("ServerHello.cipher_suite")
        guard let suite = TLSCipherSuite(rawValue: suiteRaw) else {
            throw TLSPSKError.unsupportedCipherSuite(suiteRaw)
        }
        // PSK 的哈希必须与套件的哈希一致，否则 binder / Finished 全对不上。
        guard suite.hash.length == pskHash.length else {
            throw TLSPSKError.pskHashMismatch(cipherSuite: suiteRaw, pskHashBytes: pskHash.length)
        }
        let compression = try reader.u8("ServerHello.legacy_compression_method")
        guard compression == 0 else {
            throw TLSPSKError.malformed("ServerHello 压缩方法 \(compression)，TLS 1.3 必须是 0")
        }

        let extensions = try parseExtensions(&reader, context: "ServerHello")
        guard reader.isAtEnd else {
            throw TLSPSKError.malformed("ServerHello 扩展区之后还有 \(reader.remaining) 字节")
        }

        // supported_versions 必须选中 0x0304
        var selectedVersion: UInt16?
        var keyShareBody: Data?
        var selectedPSKIdentity: UInt16?
        var preSharedKeyPresent = false

        for ext in extensions {
            switch ext.type {
            case ExtensionType.supportedVersions:
                var r = TLSReader(ext.body)
                selectedVersion = try r.u16("ServerHello.supported_versions")
                guard r.isAtEnd else {
                    throw TLSPSKError.malformed("supported_versions 长度异常")
                }
            case ExtensionType.keyShare:
                keyShareBody = ext.body
            case ExtensionType.preSharedKey:
                preSharedKeyPresent = true
                var r = TLSReader(ext.body)
                selectedPSKIdentity = try r.u16("ServerHello.pre_shared_key.selected_identity")
                guard r.isAtEnd else {
                    throw TLSPSKError.malformed("pre_shared_key 长度异常")
                }
            default:
                // 其它扩展（例如 server 侧的 supported_groups、或未知扩展）忽略。
                continue
            }
        }

        guard let version = selectedVersion else {
            throw TLSPSKError.unsupportedVersion(0x0303)
        }
        guard version == 0x0304 else {
            throw TLSPSKError.unsupportedVersion(version)
        }

        // 必须选中我们的 PSK，否则就只能走证书，而本实现不支持证书。
        guard preSharedKeyPresent, let identity = selectedPSKIdentity else {
            throw TLSPSKError.pskNotAccepted
        }
        guard identity == 0 else {
            throw TLSPSKError.pskIdentityMismatch(identity)
        }

        // key_share：psk_dhe_ke 必须有 ECDHE 那一半。
        guard let shareBody = keyShareBody else {
            throw TLSPSKError.badKeyShare("ServerHello 缺少 key_share 扩展")
        }
        var shareReader = TLSReader(shareBody)
        let group = try shareReader.u16("ServerHello.key_share.group")
        guard group == groupX25519 else {
            // 非 x25519 只可能来自 HRR 或对端违约，两者都不支持。
            throw TLSPSKError.unsupportedGroup(group)
        }
        let keyExchange = try shareReader.vec16("ServerHello.key_share.key_exchange")
        guard shareReader.isAtEnd else {
            throw TLSPSKError.malformed("ServerHello.key_share 之后还有多余字节")
        }
        guard keyExchange.count == 32 else {
            throw TLSPSKError.badKeyShare("x25519 公钥长度 \(keyExchange.count)，期望 32")
        }

        return ParsedServerHello(cipherSuite: suite, keyShare: keyExchange)
    }

    /// 解析 `Extension extensions<..>` 块。
    private static func parseExtensions(
        _ reader: inout TLSReader,
        context: String
    ) throws -> [ParsedExtension] {
        let totalLength = Int(try reader.u16("\(context).extensions 长度"))
        let block = try reader.take(totalLength, "\(context).extensions")
        var inner = TLSReader(block)
        var out: [ParsedExtension] = []
        while !inner.isAtEnd {
            let type = try inner.u16("\(context) 扩展类型")
            let length = Int(try inner.u16("\(context) 扩展 0x\(String(format: "%04x", type)) 长度"))
            let body = try inner.take(
                length,
                "\(context) 扩展 0x\(String(format: "%04x", type)) 内容"
            )
            out.append(ParsedExtension(type: type, body: body))
        }
        return out
    }

    /// EncryptedExtensions 只需要结构合法；纯 PSK 下没有 ALPN/early_data 等需要协商的东西。
    private static func validateEncryptedExtensions(_ message: Data) throws {
        var outer = TLSReader(message)
        let type = try outer.u8("EncryptedExtensions 类型")
        guard type == HandshakeType.encryptedExtensions else {
            throw TLSPSKError.handshakeOrderViolation(expected: "EncryptedExtensions", got: type)
        }
        let bodyLength = try outer.u24("EncryptedExtensions 长度")
        let body = try outer.take(bodyLength, "EncryptedExtensions 主体")
        guard outer.isAtEnd else {
            throw TLSPSKError.malformed("EncryptedExtensions 之后还有 \(outer.remaining) 字节")
        }
        var reader = TLSReader(body)
        let extensions = try parseExtensions(&reader, context: "EncryptedExtensions")
        guard reader.isAtEnd else {
            throw TLSPSKError.malformed("EncryptedExtensions 扩展区之后还有 \(reader.remaining) 字节")
        }
        for ext in extensions {
            switch ext.type {
            case ExtensionType.serverName, ExtensionType.supportedGroups:
                continue // 允许出现，内容对我们没有影响
            default:
                // RFC 8446 §4.3.1 明确禁止在 EncryptedExtensions 里出现的扩展
                // （key_share / pre_shared_key / supported_versions 等）一律视为违约。
                if ext.type == ExtensionType.keyShare
                    || ext.type == ExtensionType.preSharedKey
                    || ext.type == ExtensionType.supportedVersions
                    || ext.type == ExtensionType.pskKeyExchangeModes
                {
                    throw TLSPSKError.malformed(
                        "EncryptedExtensions 里出现了不允许的扩展 0x\(String(format: "%04x", ext.type))"
                    )
                }
            }
        }
    }

    // MARK: 记录层读取

    private struct InboundRecord {
        let type: UInt8
        let content: Data
    }

    /// 握手期收到的原始字节（诊断用）。
    ///
    /// 四轮基于推断的修复都没改变 protocol_version(70)，需要看到对端真实
    /// 回包才能定位。alert 只有 level + description 两字节，信息量不足。
    private var inboundTrace = Data()

    /// 握手期收到的原始字节摘要（十六进制前 64 字节 + 总长），供真机回传。
    var inboundTraceSummary: String {
        guard !inboundTrace.isEmpty else { return "无" }
        let head = inboundTrace.prefix(64).map { String(format: "%02x", $0) }.joined()
        return "\(inboundTrace.count) 字节：\(head)\(inboundTrace.count > 64 ? "…" : "")"
    }

    /// 读一条记录并解密。返回 nil 表示记录边界上的干净 EOF。
    private func readInboundRecord() async throws -> InboundRecord? {
        let header: Data
        do {
            header = try await reader.readExact(5)
            inboundTrace.append(header)
        } catch let error as StreamError {
            // 干净 EOF 只会出现在记录边界；如果 buffer 里还有半条记录残留，那是被截断了。
            var isClosed = false
            if case .closed = error { isClosed = true }
            if isClosed, reader.buffered == 0 {
                return nil
            }
            throw TLSPSKError.truncatedRecord("记录头读取中断（残留 \(reader.buffered) 字节）")
        }

        let headerBytes = [UInt8](header)
        let recordType = headerBytes[0]
        let version = UInt16(headerBytes[1]) << 8 | UInt16(headerBytes[2])
        // RFC 8446 §5.1：legacy_record_version「This field is deprecated and
        // MUST be ignored for all purposes」。
        //
        // 「完全忽略」意味着任何取值都不得影响接受或拒绝结果——用白名单放行
        // 0x0301/0x0303 仍是近似实现（0x0300、0x0302 等会被拒）。真机实测
        // 设备回 0x0301，此前一律要求 0x0303 会直接握手失败。
        // 因此这里不做任何校验；版本协商由 ClientHello/ServerHello 的
        // supported_versions 扩展负责（§4.2.1）。
        _ = version
        let length = Int(headerBytes[3]) << 8 | Int(headerBytes[4])
        guard length <= Self.maxCiphertext else {
            throw TLSPSKError.recordOverflow(length)
        }

        let payload: Data
        do {
            payload = length == 0 ? Data() : try await reader.readExact(length)
            inboundTrace.append(payload)
        } catch {
            throw TLSPSKError.truncatedRecord("记录体需要 \(length) 字节但被截断")
        }

        // 明文 CCS：握手期间（以及部分实现握手后）都可能插入，静默丢弃。
        if recordType == ContentType.changeCipherSpec {
            return InboundRecord(type: ContentType.changeCipherSpec, content: Data())
        }

        guard let protection = readProtection else {
            // 还没有读密钥：只可能是明文 handshake / alert。
            guard recordType == ContentType.handshake || recordType == ContentType.alert else {
                throw TLSPSKError.unexpectedRecord(type: recordType, phase: "握手明文阶段")
            }
            return InboundRecord(type: recordType, content: payload)
        }

        // 已有读密钥：TLS 1.3 之后所有记录都必须是 application_data 外壳。
        guard recordType == ContentType.applicationData else {
            throw TLSPSKError.unexpectedRecord(type: recordType, phase: "加密握手阶段")
        }
        let opened = try protection.open(header: header, ciphertext: payload)
        return InboundRecord(type: opened.type, content: opened.content)
    }

    /// 取下一条完整握手消息（含 4 字节头），自动处理跨记录分片。
    private func nextHandshakeMessage() async throws -> Data {
        while true {
            if let message = takeBufferedHandshakeMessage() {
                return message
            }
            guard let record = try await readInboundRecord() else {
                throw TLSPSKError.streamClosed("握手期间")
            }
            switch record.type {
            case ContentType.handshake:
                handshakeBuffer.append(record.content)
            case ContentType.changeCipherSpec:
                continue
            case ContentType.alert:
                throw Self.alertError(from: record.content, trace: inboundTraceSummary)
            default:
                throw TLSPSKError.unexpectedRecord(type: record.type, phase: "握手阶段")
            }
        }
    }

    /// 从 handshakeBuffer 里取一条完整握手消息；不足一条则返回 nil。
    private func takeBufferedHandshakeMessage() -> Data? {
        guard handshakeBuffer.count >= 4 else { return nil }
        let head = [UInt8](handshakeBuffer.prefix(4))
        let length = Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3])
        let total = 4 + length
        guard handshakeBuffer.count >= total else { return nil }
        let message = Data(handshakeBuffer.prefix(total))
        handshakeBuffer.removeFirst(total)
        return message
    }

    // MARK: Post-handshake 消息

    /// 消化 handshakeBuffer 里所有完整的 post-handshake 消息。
    ///
    /// - NewSessionTicket(4)：纯外部 PSK、不做恢复，解析到就丢弃（不参与 transcript，
    ///   TLS 1.3 里 NST 本来就不进 transcript）。
    /// - KeyUpdate(24)：重算本方向密钥（见文件头说明）。
    private func drainPostHandshakeMessages() async throws {
        while let message = takeBufferedHandshakeMessage() {
            let messageType = message[message.startIndex]
            switch messageType {
            case HandshakeType.newSessionTicket:
                // 记录一下长度即可，不做任何事。
                continue
            case HandshakeType.keyUpdate:
                try await handleKeyUpdate(message)
            default:
                throw TLSPSKError.unexpectedPostHandshakeMessage(messageType)
            }
        }
    }

    /// 处理对端的 KeyUpdate。
    ///
    /// 收到 KeyUpdate 时，这条记录本身是用**旧**密钥解密的（已经解完），此后本方向必须
    /// 换成下一代密钥。如果对端要求 `update_requested(1)`，我们还必须在发送下一条应用数据
    /// 之前回一条 `update_not_requested(0)` 的 KeyUpdate（RFC 8446 §7.2）。
    private func handleKeyUpdate(_ message: Data) async throws {
        let body = message.dropFirst(4)
        guard body.count == 1, let request = body.first else {
            throw TLSPSKError.keyUpdateMalformed("KeyUpdate 主体长度 \(body.count)，期望 1")
        }
        guard request <= 1 else {
            throw TLSPSKError.keyUpdateMalformed("request_update = \(request)，只允许 0 或 1")
        }
        guard let inbound = readProtection else {
            throw TLSPSKError.keyUpdateMalformed("尚未建立读密钥就收到 KeyUpdate")
        }
        // 先换读密钥，再决定要不要回消息（回的这条用我们的旧写密钥，随后自己换）。
        inbound.updateTrafficSecret()

        if request == 1 {
            await writeLock.acquire()
            defer { writeLock.release() }
            try await sendKeyUpdateLocked(requestUpdate: false)
        }
    }

    /// 发送一条 KeyUpdate，并把写密钥换成下一代。调用方必须已持有 writeLock。
    private func sendKeyUpdateLocked(requestUpdate: Bool) async throws {
        guard let protection = writeProtection else {
            throw TLSPSKError.internalFailure("写密钥缺失，无法发送 KeyUpdate")
        }
        let body = Data([requestUpdate ? UInt8(1) : UInt8(0)])
        let message = TLSWire.handshakeMessage(type: HandshakeType.keyUpdate, body: body)
        // KeyUpdate 这条记录本身用当前这一代密钥加密。
        try await sendProtectedRecord(
            message,
            contentType: ContentType.handshake,
            protection: protection
        )
        protection.updateTrafficSecret()
    }

    // MARK: 记录层写出

    private func sendPlaintextRecord(_ content: Data, type: UInt8) async throws {
        guard content.count <= Self.maxPlaintext else {
            throw TLSPSKError.internalFailure(
                "明文记录 \(content.count) 字节超过 2^14，本实现未做握手分片"
            )
        }
        // 初始 ClientHello 的记录版本按 §5.1 用 0x0301；其余明文记录用 0x0303。
        let version: UInt16 = (type == ContentType.handshake && !handshakeDone) ? 0x0301 : 0x0303
        let record = TLSWire.recordHeader(type: type, length: content.count, version: version) + content
        try await writeAll(stream, record)
    }

    private func sendProtectedRecord(
        _ content: Data,
        contentType: UInt8,
        protection: TLSRecordProtection
    ) async throws {
        guard content.count <= Self.maxPlaintext else {
            throw TLSPSKError.internalFailure(
                "记录明文 \(content.count) 字节超过 2^14，调用方应先行分片"
            )
        }
        let record = try protection.seal(content: content, contentType: contentType)
        try await writeAll(stream, record)
    }

    // MARK: 小工具

    /// 把 alert 记录体转成可读错误。
    private static func alertError(from content: Data, trace: String) -> TLSPSKError {
        let bytes = [UInt8](content)
        guard bytes.count >= 2 else {
            return .malformed("alert 记录只有 \(bytes.count) 字节")
        }
        return .serverAlert(level: bytes[0], description: bytes[1], inbound: trace)
    }

    /// 密码学安全随机。用标准库的 `SystemRandomNumberGenerator`（Darwin 上由 arc4random /
    /// getentropy 支撑），避免额外引入 Security.framework。
    private static func secureRandom(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        var bytes = [UInt8]()
        bytes.reserveCapacity(count)
        for _ in 0..<count {
            bytes.append(UInt8.random(in: UInt8.min...UInt8.max, using: &generator))
        }
        return Data(bytes)
    }
}
