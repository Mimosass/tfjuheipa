import XCTest
@testable import TFRelay

/// 中转控制 API 客户端的离线测试。
///
/// 用 URLProtocol 拦截全部请求：验证请求构造、响应解包与错误映射，
/// 不触碰任何真实网络。
final class RelayClientTests: XCTestCase {

    private let root = URL(string: "http://tf-relay.test:8799")!
    private let clientVersion = ClientVersion(version: "4.4.1", build: "100")
    private let device = DevicePublicInfo(
        deviceModel: "iPhone17,2",
        deviceName: "测试机",
        headers: ["Accept-Language": "zh-CN"]
    )

    override func setUp() {
        super.setUp()
        StubProtocol.reset()
    }

    override func tearDown() {
        StubProtocol.reset()
        super.tearDown()
    }

    private func makeClient() -> RelayClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubProtocol.self]
        return RelayClient(session: URLSession(configuration: configuration))
    }

    // MARK: - 请求构造

    func testInitializePostsClientAndDevice() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)

        let request = try XCTUnwrap(StubProtocol.recorded.first)
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.path, "/api/v1/control/initialize")
        XCTAssertEqual(request.headers["Accept"], "application/json")
        XCTAssertEqual(request.headers["Content-Type"], "application/json")
        XCTAssertEqual(request.headers["Cache-Control"], "no-store")

        let body = try XCTUnwrap(request.jsonBody)
        XCTAssertEqual((body["client"] as? [String: Any])?["version"] as? String, "4.4.1")
        XCTAssertEqual((body["client"] as? [String: Any])?["build"] as? String, "100")
        XCTAssertEqual((body["device"] as? [String: Any])?["deviceModel"] as? String, "iPhone17,2")
        XCTAssertEqual((body["device"] as? [String: Any])?["deviceName"] as? String, "测试机")
        XCTAssertEqual(
            ((body["device"] as? [String: Any])?["headers"] as? [String: String])?["Accept-Language"],
            "zh-CN"
        )
    }

    /// 相对路径必须基于 root 解析，不能丢端口。
    func testRelativePathResolvesAgainstRoot() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
        let request = try XCTUnwrap(StubProtocol.recorded.first)
        XCTAssertEqual(request.host, "tf-relay.test")
        XCTAssertEqual(request.port, 8799)
    }

    func testResetPostsEmptyBody() async throws {
        StubProtocol.enqueue(.json(200, ["data": [:]]))
        try await makeClient().reset(root: root)
        let request = try XCTUnwrap(StubProtocol.recorded.first)
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.path, "/api/v1/control/reset")
    }

    /// listAccounts 必须先 initialize 再取列表。
    func testListAccountsInitializesThenGets() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        StubProtocol.enqueue(.json(200, ["data": []]))
        _ = try await makeClient().listAccounts(root: root, client: clientVersion, device: device)

        XCTAssertEqual(StubProtocol.recorded.count, 2)
        XCTAssertEqual(StubProtocol.recorded[0].path, "/api/v1/control/initialize")
        XCTAssertEqual(StubProtocol.recorded[1].path, "/api/v1/store-accounts")
        XCTAssertEqual(StubProtocol.recorded[1].method, "GET")
        XCTAssertNil(StubProtocol.recorded[1].jsonBody, "GET 不带请求体")
    }

    func testImportAccountPostsMaterialsAndReturnsId() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        StubProtocol.enqueue(.json(200, ["data": ["id": "acc-42"]]))
        let materials = sampleMaterials()
        let id = try await makeClient().importAccount(
            root: root, materials: materials, client: clientVersion, device: device
        )
        XCTAssertEqual(id, "acc-42")
        let request = try XCTUnwrap(StubProtocol.recorded.last)
        XCTAssertEqual(request.path, "/api/v1/store-accounts/import")
        XCTAssertEqual(request.method, "POST")
    }

    func testImportAccountRejectsMissingId() async {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        StubProtocol.enqueue(.json(200, ["data": [:]]))
        do {
            _ = try await makeClient().importAccount(
                root: root, materials: sampleMaterials(), client: clientVersion, device: device
            )
            XCTFail("缺少 id 应当失败")
        } catch let error as RelayServiceError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testRemoveAccountUsesDelete() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        StubProtocol.enqueue(.json(200, ["data": [:]]))
        try await makeClient().removeAccount(id: "acc-1", root: root, client: clientVersion, device: device)
        let request = try XCTUnwrap(StubProtocol.recorded.last)
        XCTAssertEqual(request.method, "DELETE")
        XCTAssertTrue(request.path.contains("acc-1"), "路径应包含账号编号，实际 \(request.path)")
    }

    // MARK: - 响应解包

    func testUnwrapsDataEnvelope() async throws {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "100"]]]))
        _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
        // 成功即说明 data 信封被正确解包。
    }

    func testRejectsMissingDataField() async {
        StubProtocol.enqueue(.json(200, ["client": ["version": "4.4.1"]]))
        do {
            _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
            XCTFail("缺少 data 字段应当失败")
        } catch let error as RelayServiceError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testAcceptsEmptyBodyAsEmptyDict() async throws {
        StubProtocol.enqueue(.raw(200, Data()))
        try await makeClient().reset(root: root)
    }

    func testRejectsNonJSONBody() async {
        StubProtocol.enqueue(.raw(200, Data("<html>not json</html>".utf8)))
        do {
            try await makeClient().reset(root: root)
            XCTFail("非 JSON 正文应当失败")
        } catch let error as RelayServiceError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 客户端版本回显

    func testInitializeRejectsVersionMismatch() async {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.0", "build": "100"]]]))
        do {
            _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
            XCTFail("版本不符应当失败")
        } catch let error as RelayServiceError {
            XCTAssertEqual(error, .clientMismatch)
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testInitializeRejectsBuildMismatch() async {
        StubProtocol.enqueue(.json(200, ["data": ["client": ["version": "4.4.1", "build": "999"]]]))
        do {
            _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
            XCTFail("构建号不符应当失败")
        } catch let error as RelayServiceError {
            XCTAssertEqual(error, .clientMismatch)
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testInitializeRejectsMissingEcho() async {
        StubProtocol.enqueue(.json(200, ["data": ["other": 1]]))
        do {
            _ = try await makeClient().initialize(root: root, client: clientVersion, device: device)
            XCTFail("缺少回显应当失败")
        } catch let error as RelayServiceError {
            XCTAssertEqual(error, .clientMismatch)
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 错误映射

    func testMapsHTTPErrorWithServerMessage() async {
        StubProtocol.enqueue(.json(403, ["error": ["message": "账号已被锁定"]]))
        do {
            try await makeClient().reset(root: root)
            XCTFail("403 应当失败")
        } catch let error as RelayServiceError {
            guard case .http(let status, let message) = error else {
                return XCTFail("应当是 http，实际 \(error)")
            }
            XCTAssertEqual(status, 403)
            XCTAssertEqual(message, "账号已被锁定")
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testMapsHTTPErrorWithoutMessage() async {
        StubProtocol.enqueue(.raw(500, Data()))
        do {
            try await makeClient().reset(root: root)
            XCTFail("500 应当失败")
        } catch let error as RelayServiceError {
            guard case .http(let status, let message) = error else {
                return XCTFail("应当是 http，实际 \(error)")
            }
            XCTAssertEqual(status, 500)
            XCTAssertFalse(message.isEmpty, "无服务端文案时也必须给出可读说明")
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testMapsTimeout() async {
        StubProtocol.enqueue(.failure(URLError(.timedOut)))
        do {
            try await makeClient().reset(root: root)
            XCTFail("超时应当失败")
        } catch let error as RelayServiceError {
            guard case .timeout = error else {
                return XCTFail("应当是 timeout，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testMapsCancellation() async {
        StubProtocol.enqueue(.failure(URLError(.cancelled)))
        do {
            try await makeClient().reset(root: root)
            XCTFail("取消应当失败")
        } catch let error as RelayServiceError {
            XCTAssertEqual(error, .cancelled)
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testMapsTransportFailure() async {
        StubProtocol.enqueue(.failure(URLError(.notConnectedToInternet)))
        do {
            try await makeClient().reset(root: root)
            XCTFail("传输失败应当被包装")
        } catch let error as RelayServiceError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 已取消的句柄必须在发请求前就短路，不能发出网络请求。
    func testCancelledSignalShortCircuitsBeforeRequest() async {
        let signal = CancellationHandle()
        signal.cancel()
        do {
            try await makeClient().reset(root: root, signal: signal)
            XCTFail("已取消应当直接失败")
        } catch let error as RelayServiceError {
            XCTAssertEqual(error, .cancelled)
        } catch {
            XCTFail("意外错误：\(error)")
        }
        XCTAssertTrue(StubProtocol.recorded.isEmpty, "已取消时不应发出任何请求")
    }

    func testCancellationHandleResetAllowsRequestsAgain() async throws {
        let signal = CancellationHandle()
        signal.cancel()
        signal.reset()
        XCTAssertFalse(signal.isCancelled)
        StubProtocol.enqueue(.json(200, ["data": [:]]))
        try await makeClient().reset(root: root, signal: signal)
        XCTAssertEqual(StubProtocol.recorded.count, 1)
    }

    // MARK: - SyncJobDecoder

    func testDecodeSyncJobWithAccount() throws {
        let job = try SyncJobDecoder.decode([
            "id": "job-1",
            "state": "complete",
            "message": "完成",
            "account": validAccountJSON()
        ], accountId: "acc-1")
        XCTAssertEqual(job.id, "job-1")
        XCTAssertEqual(job.accountId, "acc-1")
        XCTAssertEqual(job.state, .complete)
        XCTAssertEqual(job.message, "完成")
        XCTAssertNotNil(job.account)
    }

    func testDecodeSyncJobWithoutAccount() throws {
        let job = try SyncJobDecoder.decode(["id": "job-2", "state": "running"], accountId: "acc-1")
        XCTAssertEqual(job.state, .running)
        XCTAssertNil(job.account)
        XCTAssertEqual(job.message, "")
    }

    func testDecodeSyncJobRejectsAccountIdMismatch() {
        do {
            _ = try SyncJobDecoder.decode(
                ["id": "job-1", "state": "complete", "accountId": "acc-other"],
                accountId: "acc-1"
            )
            XCTFail("账号编号不匹配应当失败")
        } catch let error as RelayServiceError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testDecodeSyncJobRejectsUnknownState() {
        for state in ["unknown", "", "DONE", "completed"] {
            XCTAssertThrowsError(
                try SyncJobDecoder.decode(["id": "j", "state": state], accountId: "acc-1"),
                "state=\(state) 应当被拒绝"
            )
        }
    }

    func testDecodeSyncJobRejectsMissingId() {
        XCTAssertThrowsError(try SyncJobDecoder.decode(["state": "complete"], accountId: "acc-1"))
        XCTAssertThrowsError(try SyncJobDecoder.decode(["id": "", "state": "complete"], accountId: "acc-1"))
    }

    func testDecodeSyncJobRejectsNonDictionary() {
        XCTAssertThrowsError(try SyncJobDecoder.decode("nope", accountId: "acc-1"))
        XCTAssertThrowsError(try SyncJobDecoder.decode(NSNull(), accountId: "acc-1"))
    }

    func testDecodeSyncJobRejectsInvalidAccount() {
        do {
            _ = try SyncJobDecoder.decode([
                "id": "job-1",
                "state": "complete",
                "account": ["id": "acc-1"] // 缺必填字段
            ], accountId: "acc-1")
            XCTFail("账号字段不完整应当失败")
        } catch {
            // 预期抛出。
        }
    }

    // MARK: - 错误文案

    func testErrorsHaveReadableDescriptions() {
        let errors: [RelayServiceError] = [
            .invalidResponse("x"),
            .http(500, ""),
            .http(500, "服务端说明"),
            .clientMismatch,
            .timeout("超时"),
            .cancelled
        ]
        for error in errors {
            XCTAssertFalse((error.errorDescription ?? "").isEmpty, "\(error) 缺少可读描述")
        }
    }

    func testHTTPErrorsAreEquatable() {
        XCTAssertEqual(RelayServiceError.http(404, "a"), .http(404, "a"))
        XCTAssertNotEqual(RelayServiceError.http(404, "a"), .http(500, "a"))
        XCTAssertEqual(RelayServiceError.cancelled, .cancelled)
    }

    // MARK: - 辅助

    private func sampleMaterials() -> LoginMaterials {
        LoginMaterials(
            appleId: "user@example.com",
            guid: "ABCDEF01-2345-6789-ABCD-EF0123456789",
            device: DevicePublicInfo(deviceModel: "iPhone17,2", deviceName: "测试机", headers: [:]),
            ck: StoreCookieBundle(
                dsId: "12345",
                storeFrontIdentifier: "143441-1,29",
                storeCookies: ["myacinfo": "cookie-value"]
            ),
            amd: AMDHeaders(machine: "machine-value", oneTimePassword: "otp-value"),
            kbSync: nil
        )
    }

    private func validAccountJSON() -> [String: Any] {
        [
            "id": "acc-1",
            "monogram": "US",
            "state": "ready",
            "appCount": 1,
            "apps": [["id": "app-1", "name": "App", "version": "1.0", "expirationState": "unexpired"]]
        ]
    }
}

// MARK: - 请求桩

/// 拦截全部 URLSession 请求，按入队顺序应答。
final class StubProtocol: URLProtocol, @unchecked Sendable {
    struct Response {
        let status: Int
        let body: Data
        let error: Error?

        static func json(_ status: Int, _ object: Any) -> Response {
            Response(status: status, body: (try? JSONSerialization.data(withJSONObject: object)) ?? Data(), error: nil)
        }

        static func raw(_ status: Int, _ data: Data) -> Response {
            Response(status: status, body: data, error: nil)
        }

        static func failure(_ error: Error) -> Response {
            Response(status: 0, body: Data(), error: error)
        }
    }

    struct RecordedRequest {
        let method: String
        let path: String
        let host: String
        let port: Int
        let headers: [String: String]
        let body: Data?

        var jsonBody: [String: Any]? {
            guard let body else { return nil }
            return try? JSONSerialization.jsonObject(with: body) as? [String: Any]
        }
    }

    private static let lock = NSLock()
    private static var queue: [Response] = []
    private static var requests: [RecordedRequest] = []

    static var recorded: [RecordedRequest] {
        lock.lock(); defer { lock.unlock() }
        return requests
    }

    static func enqueue(_ response: Response) {
        lock.lock(); defer { lock.unlock() }
        queue.append(response)
    }

    static func reset() {
        lock.lock(); defer { lock.unlock() }
        queue.removeAll()
        requests.removeAll()
    }

    private static func take() -> Response? {
        lock.lock(); defer { lock.unlock() }
        return queue.isEmpty ? nil : queue.removeFirst()
    }

    private static func record(_ request: RecordedRequest) {
        lock.lock(); defer { lock.unlock() }
        requests.append(request)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        // URLProtocol 会剥离 httpBody，先从 bodyStream 取回。
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open()
            var buffer = Data()
            let chunkSize = 4096
            var bytes = [UInt8](repeating: 0, count: chunkSize)
            while stream.hasBytesAvailable {
                let read = stream.read(&bytes, maxLength: chunkSize)
                if read <= 0 { break }
                buffer.append(contentsOf: bytes.prefix(read))
            }
            stream.close()
            body = buffer
        }

        let url = request.url
        Self.record(RecordedRequest(
            method: request.httpMethod ?? "",
            path: url?.path ?? "",
            host: url?.host ?? "",
            port: url?.port ?? 0,
            headers: request.allHTTPHeaderFields ?? [:],
            body: body
        ))

        guard let response = Self.take() else {
            client?.urlProtocol(self, didFailWithError: URLError(.unknown))
            return
        }
        if let error = response.error {
            client?.urlProtocol(self, didFailWithError: error)
            return
        }
        let http = HTTPURLResponse(
            url: url ?? URL(string: "http://stub.invalid")!,
            statusCode: response.status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        if !response.body.isEmpty {
            client?.urlProtocol(self, didLoad: response.body)
        }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
