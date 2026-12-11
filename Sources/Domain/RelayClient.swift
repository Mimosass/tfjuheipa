import Foundation

// MARK: - 错误

enum RelayServiceError: LocalizedError, Equatable {
    case invalidResponse(String)
    case http(Int, String)
    case clientMismatch
    case timeout(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .invalidResponse(let message): return message
        case .http(let status, let message): return message.isEmpty ? "账号服务请求失败（\(status)）" : message
        case .clientMismatch: return "中转未返回本次提交的客户端版本，请更新中转模块后重试"
        case .timeout(let message): return message
        case .cancelled: return "请求已取消"
        }
    }
}

// MARK: - 客户端

/// 中转服务的 HTTP 客户端。
/// 契约来源：源项目 `src/accounts/http.ts`、`src/accounts/initialize.ts`、`src/accounts/reset.ts`。
/// 只做传输与校验，不持有 UI 状态，也不做重试策略。
struct RelayClient {
    var session: URLSession
    /// 单次请求超时（秒）。
    var requestTimeout: TimeInterval = 20
    /// 拉取账号的总预算（秒）。
    var syncTimeout: TimeInterval = 70

    /// 是否在测试宿主里被构造（用默认 session 时）。
    ///
    /// 单元测试用真实 App 作 TEST_HOST，App 的视图 `.task` 会真实执行并
    /// 通过默认 session 发请求。守卫写在 transport 层而不是视图层：
    /// 任何路径只要走到真实网络就立即失败，不会挂到超时
    /// （CI 曾因请求 http://tfrelay.local/... 挂 13 分钟、job 被取消）。
    private let blocksLiveNetwork: Bool

    init(session: URLSession = .shared) {
        self.session = session
        // 显式注入 session（测试里的 StubProtocol）不受影响。
        self.blocksLiveNetwork = (session === URLSession.shared)
            && ProcessInfo.processInfo.isRunningUnitTests
    }

    // MARK: 控制接口

    /// 初始化中转：提交客户端版本与公开设备信息，要求回执一致。
    @discardableResult
    func initialize(root: URL, client: ClientVersion, device: DevicePublicInfo, signal: CancellationHandle? = nil) async throws -> ClientVersion {
        let body: [String: Any] = [
            "client": client.dictionary,
            "device": device.dictionary
        ]
        let data = try await request(root: root, method: "POST", path: "/api/v1/control/initialize", body: body, signal: signal)
        guard let dict = data as? [String: Any],
              let echoed = dict["client"] as? [String: Any],
              let version = echoed["version"] as? String else {
            throw RelayServiceError.clientMismatch
        }
        let build = echoed["build"] as? String
        guard version == client.version, build == client.build else {
            throw RelayServiceError.clientMismatch
        }
        return client
    }

    /// 清空中转侧与账号相关的固定键。配对钥匙、中转地址与本机偏好不受影响。
    func reset(root: URL, signal: CancellationHandle? = nil) async throws {
        _ = try await request(root: root, method: "POST", path: "/api/v1/control/reset", body: [:], signal: signal)
    }

    // MARK: 账号接口

    func listAccounts(root: URL, client: ClientVersion, device: DevicePublicInfo, signal: CancellationHandle? = nil) async throws -> [StoreAccount] {
        try await prepare(root: root, client: client, device: device, signal: signal)
        let data = try await request(root: root, method: "GET", path: "/api/v1/store-accounts", body: nil, signal: signal)
        return try AccountDecoder.decodeAccounts(from: data)
    }

    /// 导入已通过本地登录验证的账号材料，返回中转生成的账号编号。
    func importAccount(root: URL, materials: LoginMaterials, client: ClientVersion, device: DevicePublicInfo, signal: CancellationHandle? = nil) async throws -> String {
        try await prepare(root: root, client: client, device: device, signal: signal)
        let data = try await request(root: root, method: "POST", path: "/api/v1/store-accounts/import", body: materials.dictionary, signal: signal)
        guard let dict = data as? [String: Any], let id = dict["id"] as? String, !id.isEmpty else {
            throw RelayServiceError.invalidResponse("中转未返回导入账号编号")
        }
        return id
    }

    /// 拉取账号的完整 App 列表。中转可能同步返回最终账号，也可能返回可轮询的任务。
    func refreshAccount(
        id: String,
        root: URL,
        client: ClientVersion,
        device: DevicePublicInfo,
        onProgress: (@Sendable (SyncProgress) -> Void)? = nil,
        signal: CancellationHandle? = nil
    ) async throws -> StoreAccount {
        try await prepare(root: root, client: client, device: device, signal: signal)
        let encodedId = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id
        let deadline = Date().addingTimeInterval(syncTimeout)

        let first = try await request(root: root, method: "POST", path: "/api/v1/store-accounts/\(encodedId)/refresh", body: nil, signal: signal)
        if Date() >= deadline { throw RelayServiceError.timeout("拉取超时，请稍后刷新数据") }
        if let dict = first as? [String: Any], dict["appleId"] != nil {
            return try AccountDecoder.decodeAccount(from: dict)
        }

        var job = try SyncJobDecoder.decode(first, accountId: id)
        let jobId = job.id
        while true {
            if Date() >= deadline { throw RelayServiceError.timeout("拉取超时，请稍后刷新数据") }
            onProgress?(SyncProgress(state: job.state, message: job.message))
            switch job.state {
            case .failed:
                throw RelayServiceError.invalidResponse(job.message.isEmpty ? "拉取未完成，请重试" : job.message)
            case .complete:
                guard let account = job.account else {
                    throw RelayServiceError.invalidResponse("拉取未完成，请重试")
                }
                return account
            case .running:
                break
            }
            guard !(signal?.isCancelled ?? false) else { throw RelayServiceError.cancelled }
            try await Task.sleep(nanoseconds: 400_000_000)
            let value = try await request(root: root, method: "GET", path: "/api/v1/store-accounts/\(encodedId)/refresh/\(jobId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? jobId)", body: nil, signal: signal)
            let next = try SyncJobDecoder.decode(value, accountId: id)
            guard next.id == jobId else { throw RelayServiceError.invalidResponse("账号拉取任务不匹配") }
            job = next
        }
    }

    func removeAccount(id: String, root: URL, client: ClientVersion, device: DevicePublicInfo, signal: CancellationHandle? = nil) async throws {
        try await prepare(root: root, client: client, device: device, signal: signal)
        let encodedId = id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id
        _ = try await request(root: root, method: "DELETE", path: "/api/v1/store-accounts/\(encodedId)", body: nil, signal: signal)
    }

    // MARK: 传输

    private func prepare(root: URL, client: ClientVersion, device: DevicePublicInfo, signal: CancellationHandle?) async throws {
        try await initialize(root: root, client: client, device: device, signal: signal)
    }

    private func request(
        root: URL,
        method: String,
        path: String,
        body: Any?,
        signal: CancellationHandle?
    ) async throws -> Any {
        guard !(signal?.isCancelled ?? false) else { throw RelayServiceError.cancelled }
        // 测试宿主里用默认 session 发真实请求 = 挂到超时。直接拒绝。
        guard !blocksLiveNetwork else {
            throw RelayServiceError.invalidResponse("单元测试中禁止真实网络请求")
        }
        guard let url = URL(string: path, relativeTo: root) else {
            throw RelayServiceError.invalidResponse("中转地址无效")
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = requestTimeout
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let error as URLError where error.code == .cancelled {
            throw RelayServiceError.cancelled
        } catch let error as URLError where error.code == .timedOut {
            throw RelayServiceError.timeout("中转请求超时，请检查网络与中转地址")
        } catch {
            throw RelayServiceError.invalidResponse(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw RelayServiceError.invalidResponse("中转未返回有效响应")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw RelayServiceError.http(http.statusCode, Self.errorMessage(from: data, status: http.statusCode))
        }

        guard !data.isEmpty else { return [String: Any]() }
        guard let object = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            throw RelayServiceError.invalidResponse("中转返回的内容不是有效 JSON")
        }
        if let dict = object as? [String: Any] {
            guard let payload = dict["data"] else {
                throw RelayServiceError.invalidResponse("账号服务返回格式不正确")
            }
            return payload
        }
        throw RelayServiceError.invalidResponse("账号服务返回格式不正确")
    }

    private static func errorMessage(from data: Data, status: Int) -> String {
        if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let error = object["error"] as? [String: Any],
           let message = error["message"] as? String, !message.isEmpty {
            return message
        }
        return "账号服务请求失败（\(status)）"
    }
}

// MARK: - 辅助类型

/// 取消句柄：UI 侧持有，服务端不关心具体实现。
final class CancellationHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var _cancelled = false

    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return _cancelled
    }

    func cancel() {
        lock.lock(); _cancelled = true; lock.unlock()
    }

    func reset() {
        lock.lock(); _cancelled = false; lock.unlock()
    }
}

enum SyncJobState: String, Sendable {
    case running
    case complete
    case failed
}

struct SyncProgress: Sendable {
    var state: SyncJobState
    var message: String
}

struct SyncJob: Sendable {
    var id: String
    var accountId: String
    var state: SyncJobState
    var message: String
    var account: StoreAccount?
}

enum SyncJobDecoder {
    static func decode(_ value: Any, accountId: String) throws -> SyncJob {
        guard let dict = value as? [String: Any],
              let id = dict["id"] as? String, !id.isEmpty,
              let stateRaw = dict["state"] as? String,
              let state = SyncJobState(rawValue: stateRaw) else {
            throw RelayServiceError.invalidResponse("账号拉取任务格式不正确")
        }
        if let jobAccountId = dict["accountId"] as? String, jobAccountId != accountId {
            throw RelayServiceError.invalidResponse("账号拉取任务不匹配")
        }
        let message = dict["message"] as? String ?? ""
        var account: StoreAccount?
        if let raw = dict["account"], !(raw is NSNull) {
            account = try AccountDecoder.decodeAccount(from: raw)
        }
        return SyncJob(id: id, accountId: accountId, state: state, message: message, account: account)
    }
}

// MARK: - 编码辅助

extension ClientVersion {
    var dictionary: [String: Any] {
        var value: [String: Any] = ["version": version]
        if let build { value["build"] = build }
        return value
    }
}

extension DevicePublicInfo {
    var dictionary: [String: Any] {
        [
            "deviceModel": deviceModel,
            "deviceName": deviceName,
            "headers": headers
        ]
    }
}