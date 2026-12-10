import Foundation

// MARK: - 商店账号模型

enum AccountState: String, Codable, Sendable {
    case ready
    case pending
    case expired

    var label: String {
        switch self {
        case .ready: return "正常"
        case .pending: return "同步中"
        case .expired: return "已过期"
        }
    }
}

enum AppExpirationState: String, Codable, Sendable, CaseIterable {
    case unexpired
    case expired
    case unknown

    var label: String {
        switch self {
        case .unexpired: return "有效"
        case .expired: return "已过期"
        case .unknown: return "未知"
        }
    }
}

struct AccountApp: Codable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String?
    var version: String?
    var expirationState: AppExpirationState?

    var effectiveExpiration: AppExpirationState { expirationState ?? .unknown }
    var displayName: String { name ?? id }
}

struct AccountRegion: Codable, Hashable, Sendable {
    var code: String
    var name: String
}

struct AccountAppCounts: Codable, Hashable, Sendable {
    var unexpired: Int
    var expired: Int
    var unknown: Int
}

/// 中转返回的商店账号。DSID 以十进制字符串传输，不能用整数承载。
struct StoreAccount: Codable, Identifiable, Hashable, Sendable {
    var id: String
    var dsId: String?
    var accountId: String?
    var appleId: String?
    var monogram: String
    var region: AccountRegion?
    var state: AccountState
    var appCount: Int
    var appCounts: AccountAppCounts?
    var updatedAt: String?
    var apps: [AccountApp]

    var displayIdentifier: String { appleId ?? "未命名账号" }

    var regionText: String {
        guard let region else { return "地区未知" }
        return "\(region.name) · \(region.code)"
    }

    /// 按到期状态分组，顺序固定，避免展开列表顺序在刷新后跳动。
    func groupedApps() -> [(AppExpirationState, [AccountApp])] {
        AppExpirationState.allCases.compactMap { state in
            let items = apps.filter { $0.effectiveExpiration == state }
            return items.isEmpty ? nil : (state, items)
        }
    }

    var updatedDate: Date? {
        guard let updatedAt else { return nil }
        return ISO8601DateFormatter.tfRelay.date(from: updatedAt) ?? ISO8601DateFormatter.tfRelayFractional.date(from: updatedAt)
    }
}

extension ISO8601DateFormatter {
    static let tfRelay: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()

    static let tfRelayFractional: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()
}

// MARK: - 账号服务响应解码

/// 把传输校验集中在接入处，页面无需逐层防御不完整的服务响应。
/// 校验规则逐条对齐源项目的 `decodeAccount`，包括 DSID 精度与计分一致性。
enum AccountDecodingError: LocalizedError {
    case incomplete

    var errorDescription: String? { "账号服务返回的数据不完整，请稍后重试" }
}

enum AccountDecoder {
    static func decodeAccounts(from value: Any) throws -> [StoreAccount] {
        guard let array = value as? [Any] else { throw AccountDecodingError.incomplete }
        let accounts = try array.map { try decodeAccount(from: $0) }
        guard Set(accounts.map(\.id)).count == accounts.count else { throw AccountDecodingError.incomplete }
        return accounts
    }

    static func decodeAccount(from value: Any) throws -> StoreAccount {
        guard let dict = value as? [String: Any] else { throw AccountDecodingError.incomplete }

        /// `optional` 为真时：键缺失或值为 null 都返回 nil（与源实现一致，
        /// `accountId` / `appleId` 本来就是可选字段）；非可选字段缺失才报错。
        func requireText(_ key: String, optional: Bool = false) throws -> String? {
            guard let raw = dict[key] else {
                if optional { return nil }
                throw AccountDecodingError.incomplete
            }
            if raw is NSNull {
                if optional { return nil }
                throw AccountDecodingError.incomplete
            }
            guard let text = raw as? String, !text.isEmpty else { throw AccountDecodingError.incomplete }
            return text
        }

        let id = try requireText("id")!
        let monogram = try requireText("monogram")!
        let appleId = try requireText("appleId", optional: true)
        let accountId = try requireText("accountId", optional: true)

        // DSID：十进制字符串，uint64 范围内。
        if let raw = dict["dsId"], !(raw is NSNull) {
            guard let text = raw as? String, text.range(of: "^[1-9][0-9]{0,19}$", options: .regularExpression) != nil else {
                throw AccountDecodingError.incomplete
            }
            if text.count == 20, text > "18446744073709551615" { throw AccountDecodingError.incomplete }
        }

        guard let stateRaw = dict["state"] as? String, let state = AccountState(rawValue: stateRaw) else {
            throw AccountDecodingError.incomplete
        }
        guard let appCount = (dict["appCount"] as? NSNumber)?.intValue, appCount >= 0 else {
            throw AccountDecodingError.incomplete
        }

        var counts: AccountAppCounts?
        if let raw = dict["appCounts"], !(raw is NSNull) {
            guard let countsDict = raw as? [String: Any],
                  let unexpired = (countsDict["unexpired"] as? NSNumber)?.intValue,
                  let expired = (countsDict["expired"] as? NSNumber)?.intValue,
                  let unknown = (countsDict["unknown"] as? NSNumber)?.intValue,
                  unexpired >= 0, expired >= 0, unknown >= 0,
                  unexpired + expired + unknown == appCount else {
                throw AccountDecodingError.incomplete
            }
            counts = AccountAppCounts(unexpired: unexpired, expired: expired, unknown: unknown)
        }

        var updatedAt: String?
        if let raw = dict["updatedAt"], !(raw is NSNull) {
            guard let text = raw as? String, !text.isEmpty,
                  ISO8601DateFormatter.tfRelay.date(from: text) != nil
                    || ISO8601DateFormatter.tfRelayFractional.date(from: text) != nil else {
                throw AccountDecodingError.incomplete
            }
            updatedAt = text
        }

        var region: AccountRegion?
        if let raw = dict["region"], !(raw is NSNull) {
            guard let regionDict = raw as? [String: Any],
                  let code = regionDict["code"] as? String, !code.isEmpty,
                  let name = regionDict["name"] as? String, !name.isEmpty else {
                throw AccountDecodingError.incomplete
            }
            region = AccountRegion(code: code, name: name)
        }

        guard let rawApps = dict["apps"] as? [Any], rawApps.count == appCount else {
            throw AccountDecodingError.incomplete
        }

        var apps: [AccountApp] = []
        for raw in rawApps {
            guard let appDict = raw as? [String: Any],
                  let appId = appDict["id"] as? String, !appId.isEmpty else {
                throw AccountDecodingError.incomplete
            }
            let name: String?
            if let value = appDict["name"], !(value is NSNull) {
                guard let text = value as? String, !text.isEmpty else { throw AccountDecodingError.incomplete }
                name = text
            } else { name = nil }

            let version: String?
            if let value = appDict["version"], !(value is NSNull) {
                guard let text = value as? String, !text.isEmpty else { throw AccountDecodingError.incomplete }
                version = text
            } else { version = nil }

            var expiration: AppExpirationState?
            if let value = appDict["expirationState"], !(value is NSNull) {
                guard let text = value as? String, let parsed = AppExpirationState(rawValue: text) else {
                    throw AccountDecodingError.incomplete
                }
                expiration = parsed
            }
            apps.append(AccountApp(id: appId, name: name, version: version, expirationState: expiration))
        }

        guard Set(apps.map(\.id)).count == apps.count else { throw AccountDecodingError.incomplete }

        if let counts {
            for state in AppExpirationState.allCases {
                let actual = apps.filter { $0.effectiveExpiration == state }.count
                let expected = switch state {
                case .unexpired: counts.unexpired
                case .expired: counts.expired
                case .unknown: counts.unknown
                }
                guard actual == expected else { throw AccountDecodingError.incomplete }
            }
        }

        return StoreAccount(
            id: id,
            dsId: dict["dsId"] as? String,
            accountId: accountId,
            appleId: appleId,
            monogram: monogram,
            region: region,
            state: state,
            appCount: appCount,
            appCounts: counts,
            updatedAt: updatedAt,
            apps: apps
        )
    }
}