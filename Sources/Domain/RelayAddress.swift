import Foundation
import UIKit

// MARK: - 中转地址

/// 中转地址的读取、校验与持久化。
/// 与源项目保持一致：默认 `http://tf-relay.test`，只接受 HTTP/HTTPS，且不允许携带凭据或片段。
struct RelayAddress: Equatable, Sendable {
    /// 默认中转地址。
    ///
    /// 源项目用 `http://tf-relay.test`；这里换成 `tfrelay.local`，避免与用户
    /// 机器上已有的 Surge/Loon 模块脚本里可能出现的 `tf-relay.test` 撞名。
    /// `.local` 保留 RFC 6762 的本地域名语义，不会被公网 DNS 解析。
    /// 用户仍可在中转卡里改成自己的实际地址。
    static let defaultRoot = "http://tfrelay.local"
    static let storageKey = "server_root"

    var raw: String

    init(_ raw: String) {
        self.raw = raw
    }

    /// 读取最近一次保存的地址。
    static func stored() -> RelayAddress {
        let value = UserDefaults.standard.string(forKey: storageKey)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return RelayAddress(value.isEmpty ? defaultRoot : value)
    }

    func save() {
        UserDefaults.standard.set(raw, forKey: Self.storageKey)
    }

    /// 校验并返回规范化字符串（与源项目同样的三条错误文案）。
    func validated() throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let address = trimmed.isEmpty ? Self.defaultRoot : trimmed
        guard let components = URLComponents(string: address) else {
            throw RelayAddressError.invalidFormat
        }
        guard let scheme = components.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw RelayAddressError.invalidProtocol
        }
        guard let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil, components.fragment == nil else {
            throw RelayAddressError.invalidCredentials
        }
        return address
    }

    func url() throws -> URL {
        let text = try validated()
        guard let url = URL(string: text) else { throw RelayAddressError.invalidFormat }
        return url
    }
}

enum RelayAddressError: LocalizedError, Equatable {
    case invalidFormat
    case invalidProtocol
    case invalidCredentials

    var errorDescription: String? {
        switch self {
        case .invalidFormat: return "请输入完整的 HTTP 或 HTTPS 中转地址"
        case .invalidProtocol: return "中转地址须为 HTTP 或 HTTPS"
        case .invalidCredentials: return "中转地址不能包含账号、密码或片段"
        }
    }
}

// MARK: - TestFlight 版本

/// 设备上安装的 TestFlight 版本。中转按此选择接口实现，最低 4.4.1。
struct ClientVersion: Codable, Equatable, Sendable {
    static let minimum = ClientVersion(version: "4.4.1", build: nil)
    static let storageKey = "tf.client.protocol"

    var version: String
    var build: String?

    var display: String {
        if let build, !build.isEmpty { return "\(version) (\(build))" }
        return version
    }

    /// 读取持久化的观测；没有观测时使用已验证基线。
    static func stored() -> ClientVersion {
        guard let data = UserDefaults.standard.data(forKey: Self.storageKey),
              let value = try? JSONDecoder().decode(ClientVersion.self, from: data) else {
            return .minimum
        }
        return value
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        UserDefaults.standard.set(data, forKey: Self.storageKey)
    }
}

// MARK: - 设备信息

/// 设备公开信息，只需要型号、名称和 UA，不含任何设备标识符。
struct DevicePublicInfo: Codable, Sendable {
    var deviceModel: String
    var deviceName: String
    var headers: [String: String]

    static func current() -> DevicePublicInfo {
        var system = utsname()
        uname(&system)
        let machine = withUnsafeBytes(of: &system.machine) { buffer in
            String(decoding: buffer.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        let name = UIDevice.current.name
        return DevicePublicInfo(
            deviceModel: machine.isEmpty ? "iPhone" : machine,
            deviceName: name,
            headers: ["User-Agent": DevicePublicInfo.defaultUserAgent]
        )
    }

    /// TestFlight 客户端的公开 UA 模板。真实请求由中转补全其余头。
    static let defaultUserAgent = "TestFlight/4.4.1 (iPhone; iOS) AppleWebKit/605.1.15"
}