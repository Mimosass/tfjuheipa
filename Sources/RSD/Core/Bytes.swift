import Foundation

// MARK: - 字节工具

/// RSD 协议层统一使用 `Data` 作为字节容器。
/// 这里只提供协议用得到的定长读写与拼接，避免各模块各自实现小端/大端。
enum Bytes {
    static func concat(_ parts: Data...) -> Data {
        var out = Data()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for part in parts { out.append(part) }
        return out
    }

    static func concat(_ parts: [Data]) -> Data {
        var out = Data()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for part in parts { out.append(part) }
        return out
    }

    static func utf8(_ text: String) -> Data { Data(text.utf8) }

    static func fromUtf8(_ data: Data) -> String {
        String(decoding: data, as: UTF8.self)
    }

    static func u16be(_ value: UInt16) -> Data {
        var big = value.bigEndian
        return withUnsafeBytes(of: &big) { Data($0) }
    }

    static func u32be(_ value: UInt32) -> Data {
        var big = value.bigEndian
        return withUnsafeBytes(of: &big) { Data($0) }
    }

    static func readU32BE(_ data: Data, _ offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { throw ByteReadError.truncated }
        let slice = data[data.startIndex + offset ..< data.startIndex + offset + 4]
        return slice.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
    }

    static func u32le(_ value: UInt32) -> Data {
        var little = value.littleEndian
        return withUnsafeBytes(of: &little) { Data($0) }
    }

    static func u64le(_ value: UInt64) -> Data {
        var little = value.littleEndian
        return withUnsafeBytes(of: &little) { Data($0) }
    }

    static func readU16BE(_ data: Data, _ offset: Int) throws -> UInt16 {
        guard offset >= 0, offset + 2 <= data.count else { throw ByteReadError.truncated }
        let slice = data[data.startIndex + offset ..< data.startIndex + offset + 2]
        return slice.withUnsafeBytes { $0.loadUnaligned(as: UInt16.self).bigEndian }
    }

    static func readU32LE(_ data: Data, _ offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { throw ByteReadError.truncated }
        let slice = data[data.startIndex + offset ..< data.startIndex + offset + 4]
        return slice.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
    }

    static func readU64LE(_ data: Data, _ offset: Int) throws -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { throw ByteReadError.truncated }
        let slice = data[data.startIndex + offset ..< data.startIndex + offset + 8]
        return slice.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self).littleEndian }
    }

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    static func fromHex(_ text: String) -> Data {
        let filtered = text.filter(\.isHexDigit)
        var out = Data(capacity: filtered.count / 2)
        var index = filtered.startIndex
        while index < filtered.endIndex {
            let next = filtered.index(index, offsetBy: 2, limitedBy: filtered.endIndex) ?? filtered.endIndex
            guard let byte = UInt8(filtered[index..<next], radix: 16) else { break }
            out.append(byte)
            index = next
        }
        return out
    }

    /// 常量时间比较，避免配对校验里泄露前缀信息。
    static func equalConstantTime(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) { diff |= a ^ b }
        return diff == 0
    }

    /// 把数据右对齐补零到固定长度（X25519 / HKDF 输入常见）。
    static func leftPad(_ data: Data, to length: Int) -> Data {
        guard data.count < length else { return data }
        return Data(repeating: 0, count: length - data.count) + data
    }
}

enum ByteReadError: LocalizedError {
    case truncated

    var errorDescription: String? { "字节流长度不足" }
}