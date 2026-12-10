import Foundation

// MARK: - 配对记录

/// 一次真实 pair-verify 通过后保存的配对记录。
/// 私钥、IRK 只在内存中短期存在，落盘走 Keychain。
struct PairingRecord: Codable, Sendable {
    var deviceName: String
    var identifier: String
    /// 主机长期私钥（Ed25519 seed，32 字节）。
    var privateKey: Data
    /// 主机长期公钥（32 字节）。
    var publicKey: Data
    /// 设备提供的 alt IRK（16 字节）。
    var altIrk: Data
    /// 本机作为主机的 alt IRK（16 字节）。
    var hostAltIRK: Data?
    /// 设备的 remote pairing UDID（仅用于展示与日志，不参与认证）。
    var deviceUDID: String
    var pairedAt: Date

    enum CodingKeys: String, CodingKey {
        case deviceName, identifier, privateKey, publicKey, altIrk, hostAltIRK, deviceUDID, pairedAt
    }

    func encode() throws -> Data {
        try JSONEncoder().encode(self)
    }

    static func decode(from data: Data) throws -> PairingRecord {
        let record = try JSONDecoder().decode(PairingRecord.self, from: data)
        guard record.privateKey.count == 32,
              record.publicKey.count == 32,
              record.altIrk.count == 16,
              (record.hostAltIRK?.count ?? 16) == 16 else {
            throw RSDError.pairingFailed("配对记录字段长度无效")
        }
        return record
    }

    func save() throws {
        let data = try encode()
        guard Keychain.write(data, account: KeychainKey.pairing) else {
            throw RSDError.pairingFailed("无法写入 Keychain")
        }
    }

    static func load() -> PairingRecord? {
        guard let data = Keychain.read(account: KeychainKey.pairing) else { return nil }
        return try? decode(from: data)
    }
}