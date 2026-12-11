import Foundation

// MARK: - TLV8

/// HAP 配对数据编码。
/// 单项超过 255 字节要拆成多条同类型项，接收方按顺序拼回：
/// pair-verify 的 EncryptedData 就可能超长。
enum TLV8Type {
    static let method: UInt8 = 0x00
    static let identifier: UInt8 = 0x01
    static let salt: UInt8 = 0x02
    static let publicKey: UInt8 = 0x03
    static let proof: UInt8 = 0x04
    static let encryptedData: UInt8 = 0x05
    static let state: UInt8 = 0x06
    static let errorResponse: UInt8 = 0x07
    static let retryDelay: UInt8 = 0x08
    static let certificate: UInt8 = 0x09
    static let signature: UInt8 = 0x0a
    static let permissions: UInt8 = 0x0b
    static let fragmentData: UInt8 = 0x0c
    static let fragmentLast: UInt8 = 0x0d
    static let sessionId: UInt8 = 0x0e
    static let ttl: UInt8 = 0x0f
    static let extraData: UInt8 = 0x10
    static let info: UInt8 = 0x11
    static let acl: UInt8 = 0x12
    static let flags: UInt8 = 0x13
    static let validationData: UInt8 = 0x14
    static let signature2: UInt8 = 0x15
    static let name: UInt8 = 0x16
}

struct TLV8Entry {
    var type: UInt8
    var data: Data
}

enum TLV8 {
    static func encode(_ entries: [TLV8Entry]) -> Data {
        var parts: [Data] = []
        for entry in entries {
            var offset = 0
            if entry.data.isEmpty {
                parts.append(Data([entry.type, 0]))
                continue
            }
            while offset < entry.data.count {
                let size = min(255, entry.data.count - offset)
                var chunk = Data(capacity: 2 + size)
                chunk.append(entry.type)
                chunk.append(UInt8(size))
                // 必须用相对索引：entry.data 可能是切片（startIndex != 0），
                // 裸偏移会让 subdata(in:) 越界崩溃。validatePairing 传入的
                // 设备公钥正是 TLV8.decode 切出来的切片（真机崩溃日志确认）。
                let base = entry.data.startIndex
                chunk.append(entry.data.subdata(in: base + offset ..< base + offset + size))
                parts.append(chunk)
                offset += size
            }
        }
        return Bytes.concat(parts)
    }

    /// 解码并把连续的同类型项合并。
    static func decode(_ bytes: Data) throws -> [UInt8: Data] {
        var chunks: [UInt8: [Data]] = [:]
        var offset = 0
        while offset + 2 <= bytes.count {
            let type = bytes[bytes.startIndex + offset]
            let size = Int(bytes[bytes.startIndex + offset + 1])
            let end = offset + 2 + size
            guard end <= bytes.count else { throw TLV8Error.truncated }
            chunks[type, default: []].append(bytes.subdata(in: offset + 2 ..< end))
            offset = end
        }
        guard offset == bytes.count else { throw TLV8Error.truncated }
        return chunks.mapValues { Bytes.concat($0) }
    }

    static func hasError(_ tlv: [UInt8: Data]) -> Bool {
        guard let error = tlv[TLV8Type.errorResponse] else { return false }
        return !error.isEmpty
    }

    /// 设备返回的错误码，用于区分「配对已失效」与「代码不对」。
    static func errorCode(_ tlv: [UInt8: Data]) -> Int? {
        guard let error = tlv[TLV8Type.errorResponse], let first = error.first else { return nil }
        return Int(first)
    }

    /// 严格解码：不允许重复类型（除连续分片）并保留出现顺序。
    /// pair-setup 的 M1..M6 需要这个更严的版本。
    static func strictDecode(_ bytes: Data) throws -> [(type: UInt8, data: Data)] {
        var entries: [(type: UInt8, data: Data)] = []
        var seen = Set<UInt8>()
        var offset = 0
        var previous: UInt8 = 0
        while offset < bytes.count {
            guard offset + 2 <= bytes.count else { throw TLV8Error.truncated }
            let type = bytes[bytes.startIndex + offset]
            let size = Int(bytes[bytes.startIndex + offset + 1])
            guard offset + 2 + size <= bytes.count else { throw TLV8Error.truncated }
            if seen.contains(type), type != previous { throw TLV8Error.duplicateField }
            seen.insert(type)
            previous = type
            entries.append((type, bytes.subdata(in: offset + 2 ..< offset + 2 + size)))
            offset += 2 + size
        }
        return entries
    }
}

enum TLV8Error: LocalizedError {
    case truncated
    case duplicateField

    var errorDescription: String? {
        switch self {
        case .truncated: return "TLV8 数据截断"
        case .duplicateField: return "TLV8 截断或重复字段"
        }
    }
}