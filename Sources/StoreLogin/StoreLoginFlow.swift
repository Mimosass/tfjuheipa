import Foundation

// MARK: - 商店登录（原生部分）

// 对应源项目：
//   src/accounts/login/plist.ts      登录 plist 的 XML 构造（签名与发送共用同一份字节）
//   src/accounts/login/profile.ts    已实测的 /native 端点与请求头
//   src/accounts/login/response.ts   响应判定（限流、补码、拒绝、错误文案）
//   src/accounts/login/transport.ts  原生 POST，不用浏览器 fetch
//
// AMD/SAP 头由 WASM 运行时生成（尚未接入），因此这里把「取头」抽象成 provider：
// 拿不到 AMD 头就不发请求，绝不伪造。

enum StoreLoginProfile {
    static let endpoint = URL(string: "https://auth.itunes.apple.com/auth/v1/native")!

    /// 与已实测的 Node /native 配套配置一致；登录与 TF 使用各自对应的 UA。
    static var headers: [String: String] {
        [
            "User-Agent": "MacAppStore/3.0 com.apple.TestFlight/4.4.0 (Macintosh; OS X 27.2; 26B123) AppleWebKit/2625.2.8.11.9 AMS/1 (dt:1)",
            "X-Apple-Client-Application": "com.apple.TestFlight",
            "X-Apple-Product-Type": "Mac16,12",
            "Accept-Language": "zh-Hans-SG",
            "X-Apple-Tz": "28800",
            "Accept": "*/*",
            "Content-Type": "application/x-apple-plist"
        ]
    }

    /// 登录匹配的公开设备配置；与登录 GUID 分开，不混用。
    static let device = DevicePublicInfo(
        deviceModel: "Mac16,12",
        deviceName: "TestFlight Relay",
        headers: [
            "User-Agent": "MacAppStore/3.0 OasisBuild/692.1 Oasis/4.4.0 (Macintosh; OS X 27.2; 26B123) AppleWebKit/2625.2.8.11.9 AMS/1 (dt:1) TSE/0",
            "Accept-Language": "en-US",
            "X-Apple-Device-Model": "Mac16,12"
        ]
    )

    /// SAP 签名只允许这两个端点。
    static let sapSetupURLs: Set<String> = [
        "https://s.mzstatic.com/sap/setupCert.plist",
        "https://fpinit.itunes.apple.com/v1/signSapSetup"
    ]
}

// MARK: - plist 构造

enum LoginPlist {
    enum Value {
        case string(String)
        case bool(Bool)
        case int(Int)
        case dictionary([(String, Value)])
    }

    /// XML 只构建一次；签名与网络发送共用完全相同的 UTF-8 字节。
    static func encode(_ value: Value) throws -> Data {
        var xml = #"<?xml version="1.0" encoding="UTF-8"?>"# + "\n"
        xml += #"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"# + "\n"
        xml += #"<plist version="1.0">"#
        xml += try encodeNode(value)
        xml += "</plist>\n"
        return Data(xml.utf8)
    }

    private static func encodeNode(_ value: Value) throws -> String {
        switch value {
        case .string(let text):
            return "<string>\(try escape(text))</string>"
        case .bool(let flag):
            return flag ? "<true/>" : "<false/>"
        case .int(let number):
            return "<integer>\(number)</integer>"
        case .dictionary(let pairs):
            var out = "<dict>"
            for (key, item) in pairs {
                out += "<key>\(try escape(key))</key>"
                out += try encodeNode(item)
            }
            return out + "</dict>"
        }
    }

    /// 控制字符会让 plist 无效：源实现直接抛错，这里保持一致。
    private static func escape(_ value: String) throws -> String {
        for scalar in value.unicodeScalars {
            let code = scalar.value
            let invalid = (code <= 0x08) || code == 0x0b || code == 0x0c || (0x0e ... 0x1f).contains(code)
            if invalid { throw LoginPlistError.invalidCharacter }
        }
        return value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&apos;")
            .replacingOccurrences(of: "\r", with: "&#13;")
    }
}

enum LoginPlistError: LocalizedError {
    case invalidCharacter
    var errorDescription: String? { "登录内容含无效字符" }
}

// MARK: - 响应判定

struct StoreLoginResult {
    var hasUsername: Bool
    var hasDSID: Bool
    var verificationRequired: Bool
    var rejected: Bool

    init(decoded: [String: Any]) {
        let account = decoded["accountInfo"] as? [String: Any]
        hasUsername = (account?["appleId"] as? String)?.trimmingCharacters(in: .whitespaces).isEmpty == false

        let dsCandidate = [decoded["dsPersonId"], decoded["dsId"], account?["dsPersonId"]]
        hasDSID = dsCandidate.contains { value in
            guard let value else { return false }
            if let number = value as? NSNumber { return number.int64Value != 0 }
            if let text = value as? String { return !text.isEmpty }
            return false
        }

        verificationRequired = String(describing: decoded["customerMessage"] ?? "")
            .contains("MZFinance.BadLogin.Configurator_message")

        let failure = decoded["failureType"]
        let falsy: [Any] = ["", "0", 0, false]
        let failureIsMeaningful = !(failure == nil || failure is NSNull || falsy.contains { Self.equal($0, failure) })
        let allowedFalse = [false, 0, "0", "false"].contains { Self.equal($0, decoded["m-allowed"]) }
        rejected = failureIsMeaningful || allowedFalse
    }

    private static func equal(_ lhs: Any, _ rhs: Any?) -> Bool {
        guard let rhs else { return false }
        if let a = lhs as? String, let b = rhs as? String { return a == b }
        if let a = lhs as? NSNumber, let b = rhs as? NSNumber { return a == b }
        if let a = lhs as? Bool, let b = rhs as? Bool { return a == b }
        return false
    }
}

enum StoreLoginResponse {
    /// 只识别已知的限流标记；绝不打印上游正文或未知错误文本。
    static func retryAfter(_ raw: String) -> Int? {
        guard !raw.isEmpty else { return nil }
        if raw.allSatisfy(\.isNumber), let seconds = Int(raw) { return seconds > 0 ? seconds : nil }
        guard let date = ISO8601DateFormatter().date(from: raw) else { return nil }
        let seconds = Int(ceil(date.timeIntervalSinceNow))
        return seconds > 0 ? seconds : nil
    }

    /// Apple 可读错误只用于当前表单，不并入日志。
    static func rejectionMessage(_ decoded: [String: Any]) -> String {
        let raw = decoded["customerMessage"] as? String ?? ""
        let cleaned = raw
            .components(separatedBy: .controlCharacters).joined(separator: " ")
            .trimmingCharacters(in: .whitespaces)
        let message = String(cleaned.prefix(500))
        if !message.isEmpty, !message.contains("MZFinance.") { return message }

        let failure = String(describing: decoded["failureType"] ?? "")
        let numeric = failure.range(of: "^-?[0-9]{1,10}$", options: .regularExpression) != nil
        let suffix = numeric && failure != "0" && failure != "-0" ? "（错误码 \(failure)）" : ""
        return "商店未完成登录\(suffix)，请检查账号、安全验证或密码"
    }
}

// MARK: - 传输

/// 商店登录的请求结果：保留状态、头、Set-Cookie 与 base64 正文。
struct StoreResponse {
    var status: Int
    var headers: [String: String]
    var cookies: [(name: String, value: String, domain: String, path: String, expires: Date?)]
    var bodyBase64: String
}

enum StoreTransportError: LocalizedError {
    case missingAMDMaterial
    case network(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .missingAMDMaterial: return "设备验证材料不可用（AMD 头未生成）"
        case .network(let message): return "商店登录请求失败：\(message)"
        case .cancelled: return "已取消登录"
        }
    }
}