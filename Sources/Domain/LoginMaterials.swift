import Foundation

// MARK: - 登录材料

/// 商店 Cookie 包：完整 storefront 由 Apple 登录响应决定，本机不自行生成。
struct StoreCookieBundle: Codable, Sendable {
    var dsId: String
    var storeFrontIdentifier: String
    var storeCookies: [String: String]
}

/// AMD 头：由本地 WASM 运行时按设备身份生成，只在登录期间存在。
struct AMDHeaders: Codable, Sendable {
    var machine: String
    var oneTimePassword: String

    var dictionary: [String: String] {
        [
            "X-Apple-AMD-M": machine,
            "X-Apple-AMD": oneTimePassword
        ]
    }
}

/// 导入中转所需的完整材料。
/// 密码与验证码不在此结构中：它们只在当前登录操作内发给 Apple，不写入磁盘、不进日志。
struct LoginMaterials: Codable, Sendable {
    var appleId: String
    var guid: String
    var device: DevicePublicInfo
    var ck: StoreCookieBundle
    var amd: AMDHeaders
    var kbSync: String?

    var dictionary: [String: Any] {
        var value: [String: Any] = [
            "appleId": appleId,
            "guid": guid,
            "device": device.dictionary,
            "ck": [
                "dsId": ck.dsId,
                "storeFrontIdentifier": ck.storeFrontIdentifier,
                "storeCookies": ck.storeCookies
            ],
            "amd": [
                "machine": amd.machine,
                "oneTimePassword": amd.oneTimePassword
            ]
        ]
        if let kbSync { value["kbSync"] = kbSync }
        return value
    }
}

/// 登录身份：GUID 与匹配 AMD 首次随机生成并成对保存，验证码续试沿用本次身份。
struct LoginIdentity: Codable, Sendable {
    var guid: String
    var machine: String

    static func loadOrCreate() -> LoginIdentity {
        if let data = Keychain.read(account: KeychainKey.loginIdentity),
           let value = try? JSONDecoder().decode(LoginIdentity.self, from: data) {
            return value
        }
        let identity = LoginIdentity(
            guid: UUID().uuidString.uppercased(),
            machine: LoginIdentity.randomMachineIdentifier()
        )
        identity.save()
        return identity
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        Keychain.write(data, account: KeychainKey.loginIdentity)
    }

    /// AMD 机器标识：16 字节随机数的 base64，与设备验证身份配对使用。
    private static func randomMachineIdentifier() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes).base64EncodedString()
    }
}

// MARK: - Keychain

enum KeychainKey {
    static let pairing = "tf-relay.pairing"
    static let loginIdentity = "tf-relay.login-identity"
    static let amdState = "tf-relay.amd-state"
}

/// 最小 Keychain 封装。只覆盖本项目声明的键，不做全库清理。
enum Keychain {
    private static let service = "com.zhengkuo.tfrelay"

    static func read(account: String) -> Data? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        query[kSecAttrSynchronizable as String] = kCFBooleanFalse
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    @discardableResult
    static func write(_ data: Data, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let attributes: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecSuccess { return true }
        if status == errSecItemNotFound {
            var insert = query
            insert[kSecValueData as String] = data
            return SecItemAdd(insert as CFDictionary, nil) == errSecSuccess
        }
        return false
    }

    @discardableResult
    static func delete(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}