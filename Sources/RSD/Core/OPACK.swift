import Foundation

// MARK: - OPACK

/// Apple 的身份数据编码（有长度上限）。
/// 线路标签遵循 idevice 提交 2bc58aae：容器用定长或不定长两种形式。
indirect enum OpackValue: Equatable {
    case bool(Bool)
    case int(UInt64)
    case string(String)
    case data(Data)
    case array([OpackValue])
    /// 保留键顺序，便于与原生侧逐字节对齐。
    case dictionary([(String, OpackValue)])

    static func == (lhs: OpackValue, rhs: OpackValue) -> Bool {
        switch (lhs, rhs) {
        case (.bool(let a), .bool(let b)): return a == b
        case (.int(let a), .int(let b)): return a == b
        case (.string(let a), .string(let b)): return a == b
        case (.data(let a), .data(let b)): return a == b
        case (.array(let a), .array(let b)): return a == b
        case (.dictionary(let a), .dictionary(let b)):
            guard a.count == b.count else { return false }
            for (index, pair) in a.enumerated() {
                guard pair.0 == b[index].0, pair.1 == b[index].1 else { return false }
            }
            return true
        default: return false
        }
    }

    subscript(key: String) -> OpackValue? {
        guard case .dictionary(let pairs) = self else { return nil }
        return pairs.first { $0.0 == key }?.1
    }
}

enum OPACK {
    private static let limit = 65535

    // MARK: 编码

    static func encode(_ value: OpackValue) throws -> Data {
        var output = Data()
        try write(value, depth: 0, nodes: 0, into: &output)
        guard output.count <= limit else { throw OPACKError.tooLarge }
        return output
    }

    private static func write(_ value: OpackValue, depth: Int, nodes: Int, into output: inout Data) throws {
        var nodes = nodes
        nodes += 1
        guard nodes <= 512, depth <= 16 else { throw OPACKError.structureTooLarge }

        switch value {
        case .bool(let flag):
            output.append(flag ? 1 : 2)

        case .int(let number):
            try writeInteger(number, into: &output)

        case .string(let text):
            try writeLengthHeader(Data(text.utf8).count, base: 0x40, extended: 0x61, into: &output)
            output.append(Data(text.utf8))

        case .data(let bytes):
            try writeLengthHeader(bytes.count, base: 0x70, extended: 0x91, into: &output)
            output.append(bytes)

        case .array(let items):
            if items.count < 15 {
                output.append(UInt8(0xd0 + items.count))
            } else {
                output.append(0xdf)
            }
            for item in items {
                try write(item, depth: depth + 1, nodes: nodes, into: &output)
            }
            if items.count >= 15 { output.append(3) }

        case .dictionary(let pairs):
            if pairs.count < 15 {
                output.append(UInt8(0xe0 + pairs.count))
            } else {
                output.append(0xef)
            }
            for (key, item) in pairs {
                try write(.string(key), depth: depth + 1, nodes: nodes, into: &output)
                try write(item, depth: depth + 1, nodes: nodes, into: &output)
            }
            if pairs.count >= 15 { output.append(3) }
        }

        guard output.count <= limit else { throw OPACKError.tooLarge }
    }

    private static func writeInteger(_ number: UInt64, into output: inout Data) throws {
        if number < 40 {
            output.append(UInt8(number + 8))
            return
        }
        if number <= 255 {
            output.append(0x30)
            output.append(UInt8(number))
            return
        }
        if number <= UInt64(UInt32.max) {
            output.append(0x32)
            output.append(Bytes.u32le(UInt32(number)))
            return
        }
        output.append(0x33)
        output.append(Bytes.u64le(number))
    }

    private static func writeLengthHeader(_ length: Int, base: UInt8, extended: UInt8, into output: inout Data) throws {
        if length <= 32 {
            output.append(base &+ UInt8(length))
            return
        }
        if length <= 255 {
            output.append(extended)
            output.append(UInt8(length))
            return
        }
        if length <= limit {
            output.append(extended &+ 1)
            output.append(UInt8(length & 0xff))
            output.append(UInt8((length >> 8) & 0xff))
            return
        }
        throw OPACKError.itemTooLarge
    }

    // MARK: 解码

    static func decode(_ bytes: Data) throws -> OpackValue {
        guard bytes.count <= limit else { throw OPACKError.tooLarge }
        var reader = Reader(data: bytes)
        var nodes = 0
        let value = try read(&reader, depth: 0, nodes: &nodes)
        guard reader.offset == bytes.count else { throw OPACKError.trailingBytes }
        return value
    }

    private struct Reader {
        let data: Data
        var offset = 0

        mutating func take(_ count: Int) throws -> Data {
            guard count >= 0, offset + count <= data.count else { throw OPACKError.truncated }
            let start = data.startIndex + offset
            let slice = data[start ..< start + count]
            offset += count
            return Data(slice)
        }

        mutating func byte() throws -> UInt8 {
            try take(1).first ?? { throw OPACKError.truncated }()
        }
    }

    private static func readInteger(_ reader: inout Reader, width: Int) throws -> UInt64 {
        let bytes = try reader.take(width)
        var value: UInt64 = 0
        for index in stride(from: width - 1, through: 0, by: -1) {
            value = value &* 256 &+ UInt64(bytes[bytes.startIndex + index])
        }
        return value
    }

    private static func read(_ reader: inout Reader, depth: Int, nodes: inout Int) throws -> OpackValue {
        nodes += 1
        guard nodes <= 512, depth <= 16 else { throw OPACKError.structureTooLarge }
        let tag = try reader.byte()

        if tag == 1 { return .bool(true) }
        if tag == 2 { return .bool(false) }
        if tag >= 8, tag <= 0x2f { return .int(UInt64(tag - 8)) }

        if tag == 0x30 { return .int(try readInteger(&reader, width: 1)) }
        if tag == 0x32 { return .int(try readInteger(&reader, width: 4)) }
        if tag == 0x33 { return .int(try readInteger(&reader, width: 8)) }

        if tag >= 0x40, tag <= 0x64 {
            let count = try extendedLength(&reader, tag: tag, base: 0x40, firstExtended: 0x61)
            return .string(Bytes.fromUtf8(try reader.take(count)))
        }

        if tag >= 0x70, tag <= 0x94 {
            let count = try extendedLength(&reader, tag: tag, base: 0x70, firstExtended: 0x91)
            return .data(try reader.take(count))
        }

        if tag >= 0xd0, tag <= 0xef {
            let isDictionary = tag >= 0xe0
            let indefinite = (tag & 0x0f) == 0x0f
            let count = indefinite ? 512 : Int(tag & 0x0f)

            var items: [OpackValue] = []
            var pairs: [(String, OpackValue)] = []
            var seen = Set<String>()

            for _ in 0 ..< count {
                if indefinite, reader.offset < reader.data.count, try reader.data[reader.data.startIndex + reader.offset] == 3 {
                    reader.offset += 1
                    return isDictionary ? .dictionary(pairs) : .array(items)
                }
                let key = try read(&reader, depth: depth + 1, nodes: &nodes)
                if !isDictionary {
                    items.append(key)
                    continue
                }
                guard case .string(let name) = key, !seen.contains(name) else {
                    throw OPACKError.invalidDictionaryKey
                }
                seen.insert(name)
                let value = try read(&reader, depth: depth + 1, nodes: &nodes)
                pairs.append((name, value))
            }

            if indefinite { throw OPACKError.unterminatedContainer }
            return isDictionary ? .dictionary(pairs) : .array(items)
        }

        throw OPACKError.unsupportedTag(tag)
    }

    private static func extendedLength(_ reader: inout Reader, tag: UInt8, base: UInt8, firstExtended: UInt8) throws -> Int {
        if tag <= base &+ 32 { return Int(tag - base) }
        let exponent = Int(tag - firstExtended)
        guard exponent >= 0, exponent <= 3 else { throw OPACKError.unsupportedTag(tag) }
        let width = 1 << exponent
        return Int(try readInteger(&reader, width: width))
    }
}

enum OPACKError: LocalizedError {
    case tooLarge
    case itemTooLarge
    case structureTooLarge
    case truncated
    case trailingBytes
    case unsupportedTag(UInt8)
    case invalidDictionaryKey
    case unterminatedContainer

    var errorDescription: String? {
        switch self {
        case .tooLarge: return "OPACK 数据过大"
        case .itemTooLarge: return "OPACK 单项过大"
        case .structureTooLarge: return "OPACK 结构过大"
        case .truncated: return "OPACK 数据截断"
        case .trailingBytes: return "OPACK 尾部有多余字节"
        case .unsupportedTag(let tag): return "不支持的 OPACK 标签 \(tag)"
        case .invalidDictionaryKey: return "OPACK 字典键无效"
        case .unterminatedContainer: return "OPACK 容器未终止"
        }
    }
}