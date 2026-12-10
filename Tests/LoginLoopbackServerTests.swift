import Network
import XCTest
@testable import TFRelay

/// 登录运行时本地回环 HTTP 服务的离线测试。
///
/// 这里验证的是「服务能不能正确提供资源」与「会不会越权」，
/// 不涉及 WKWebView 是否真的把它当安全上下文（那需要真机）。
final class LoginLoopbackServerTests: XCTestCase {

    private var root: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("tfrelay-loopback-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        // 放几个代表性文件：模块脚本、WASM、以及一个不该被读到的上级文件。
        try Data("export const initialize = () => {};".utf8)
            .write(to: root.appendingPathComponent("bridge.mjs"))
        try Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00])
            .write(to: root.appendingPathComponent("sap.wasm"))
        try Data("console.log('worker');".utf8)
            .write(to: root.appendingPathComponent("crypto-worker.js"))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
        try super.tearDownWithError()
    }

    // MARK: - 启动

    func testStartsOnLoopbackAndReportsBaseURL() throws {
        let server = LoginLoopbackServer(root: root)
        defer { server.stop() }
        let base = try server.start()

        XCTAssertEqual(base.scheme, "http")
        XCTAssertEqual(base.host, "127.0.0.1", "必须只监听回环，不暴露给局域网")
        XCTAssertGreaterThan(Int(base.port ?? 0), 0)
        XCTAssertEqual(Int(server.port), base.port ?? 0)
    }

    func testEachStartGetsItsOwnPort() throws {
        let first = LoginLoopbackServer(root: root)
        let second = LoginLoopbackServer(root: root)
        defer { first.stop(); second.stop() }
        let firstURL = try first.start()
        let secondURL = try second.start()
        XCTAssertNotEqual(firstURL.port, secondURL.port)
    }

    func testStopReleasesPort() throws {
        let server = LoginLoopbackServer(root: root)
        _ = try server.start()
        XCTAssertGreaterThan(server.port, 0)
        server.stop()
        XCTAssertEqual(server.port, 0, "停止后端口应清零")
    }

    func testStopIsIdempotent() throws {
        let server = LoginLoopbackServer(root: root)
        _ = try server.start()
        server.stop()
        server.stop()
        XCTAssertEqual(server.port, 0)
    }

    // MARK: - 资源提供

    /// 用裸 NWConnection 发请求：避开 URLSession 的 ATS 策略，
    /// 直接验证服务返回的原始 HTTP 响应。
    private func rawRequest(
        _ server: LoginLoopbackServer,
        method: String = "GET",
        path: String
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        let base = try server.start()
        defer { server.stop() }
        let port = UInt16(base.port ?? 0)
        XCTAssertGreaterThan(port, 0)

        let connection = NWConnection(
            host: .ipv4(.loopback),
            port: NWEndpoint.Port(rawValue: port)!,
            using: .tcp
        )
        let queue = DispatchQueue(label: "test.loopback.client")
        // 必须等连接进入 .ready 再发送：提前发送在 iOS 上会被丢弃，
        // 表现为服务端收到 0 字节并 reset。
        let ready = DispatchSemaphore(value: 0)
        var startFailure: Error?
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                ready.signal()
            case .failed(let error), .waiting(let error):
                startFailure = error
                ready.signal()
            case .cancelled:
                ready.signal()
            default:
                break
            }
        }
        connection.start(queue: queue)
        defer { connection.cancel() }

        guard ready.wait(timeout: .now() + 10) == .success else {
            throw NSError(domain: "test", code: 3, userInfo: [NSLocalizedDescriptionKey: "连接未就绪"])
        }
        if let startFailure {
            throw NSError(domain: "test", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "连接失败：\(startFailure.localizedDescription)"
            ])
        }

        let request = "\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n"
        let sent = DispatchSemaphore(value: 0)
        connection.send(content: Data(request.utf8), completion: .contentProcessed { error in
            if let error { startFailure = error }
            sent.signal()
        })
        guard sent.wait(timeout: .now() + 10) == .success else {
            throw NSError(domain: "test", code: 5, userInfo: [NSLocalizedDescriptionKey: "发送超时"])
        }

        var buffer = Data()
        let done = DispatchSemaphore(value: 0)
        func pump() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty { buffer.append(data) }
                // 服务用 Connection: close，读到完整头或对端关闭即结束。
                let hasHeader = buffer.range(of: Data("\r\n\r\n".utf8)) != nil
                if isComplete || error != nil || hasHeader || buffer.count > 8 * 1024 * 1024 {
                    done.signal()
                } else {
                    pump()
                }
            }
        }
        pump()
        guard done.wait(timeout: .now() + 15) == .success else {
            throw NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "响应超时"])
        }

        // 按字节定位头部结束位置，避免 String.Index 与 Data 索引互相换算出错。
        guard let terminator = buffer.range(of: Data("\r\n\r\n".utf8)) else {
            throw NSError(domain: "test", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "响应不完整（收到 \(buffer.count) 字节）"
            ])
        }
        let head = String(decoding: buffer.subdata(in: 0 ..< terminator.lowerBound), as: UTF8.self)
        let body = buffer.subdata(in: terminator.upperBound ..< buffer.count)

        var lines = head.components(separatedBy: "\r\n")
        let statusLine = lines.removeFirst()
        let status = Int(statusLine.split(separator: " ").dropFirst().first.map(String.init) ?? "") ?? 0
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[line.startIndex ..< colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            headers[key] = value
        }
        return (status, headers, body)
    }

    private func get(
        _ server: LoginLoopbackServer,
        _ path: String
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        try rawRequest(server, method: "GET", path: path)
    }

    func testServesModuleScriptWithJavaScriptMime() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, headers, body) = try get(server, "/bridge.mjs")
        XCTAssertEqual(status, 200)
        XCTAssertEqual(headers["content-type"], "text/javascript", "mjs 必须以 JavaScript 类型提供")
        XCTAssertTrue(String(decoding: body, as: UTF8.self).contains("initialize"))
    }

    /// WASM 必须以 application/wasm 提供，否则 WebAssembly.instantiateStreaming 会失败。
    func testServesWasmWithCorrectMime() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, headers, body) = try get(server, "/sap.wasm")
        XCTAssertEqual(status, 200)
        XCTAssertEqual(headers["content-type"], "application/wasm")
        XCTAssertEqual(Array(body.prefix(4)), [0x00, 0x61, 0x73, 0x6D], "应原样返回 WASM 魔数")
    }

    func testServesWorkerScript() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, _, body) = try get(server, "/crypto-worker.js")
        XCTAssertEqual(status, 200)
        XCTAssertTrue(String(decoding: body, as: UTF8.self).contains("worker"))
    }

    func testRootServesBootstrapPage() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, headers, body) = try get(server, "/")
        XCTAssertEqual(status, 200)
        XCTAssertEqual(headers["content-type"], "text/html")
        let html = String(decoding: body, as: UTF8.self)
        XCTAssertTrue(html.contains("<!doctype html>"), "引导页必须给出同源上下文")
        XCTAssertTrue(html.contains("type=\"module\""), "需要 module 脚本上下文")
    }

    func testIndexHTMLServesBootstrapPage() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, _, _) = try get(server, "/index.html")
        XCTAssertEqual(status, 200)
    }

    func testResponsesDisableCaching() throws {
        let server = LoginLoopbackServer(root: root)
        let (_, headers, _) = try get(server, "/bridge.mjs")
        XCTAssertEqual(headers["cache-control"], "no-store", "登录材料不能进缓存")
    }

    func testMissingFileReturns404() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, _, _) = try get(server, "/absent.mjs")
        XCTAssertEqual(status, 404)
    }

    // MARK: - 越权防护

    /// 目录穿越必须被拒绝：不能读到资源目录之外的文件。
    func testRejectsDirectoryTraversal() throws {
        // 在上级目录放一个敏感文件。
        let secret = root.deletingLastPathComponent().appendingPathComponent("tfrelay-secret-\(UUID().uuidString).txt")
        try Data("secret".utf8).write(to: secret)
        defer { try? FileManager.default.removeItem(at: secret) }

        let server = LoginLoopbackServer(root: root)
        for path in ["/../\(secret.lastPathComponent)", "/..%2f\(secret.lastPathComponent)", "/%2e%2e/\(secret.lastPathComponent)"] {
            let (status, _, body) = try get(server, path)
            XCTAssertNotEqual(status, 200, "\(path) 不应成功")
            XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("secret"), "\(path) 不应泄露上级文件")
        }
    }

    func testRejectsNonGETMethods() throws {
        let server = LoginLoopbackServer(root: root)
        let (status, _, _) = try rawRequest(server, method: "POST", path: "/bridge.mjs")
        XCTAssertEqual(status, 405, "只应提供 GET")
    }

    func testRejectsHEADAndPUT() throws {
        for method in ["HEAD", "PUT", "DELETE"] {
            let server = LoginLoopbackServer(root: root)
            let (status, _, _) = try rawRequest(server, method: method, path: "/bridge.mjs")
            XCTAssertEqual(status, 405, "\(method) 应当被拒绝")
        }
    }

    // MARK: - MIME 映射

    func testMimeMapping() {
        XCTAssertEqual(LoginLoopbackServer.mime(for: "html"), "text/html")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "js"), "text/javascript")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "mjs"), "text/javascript")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "wasm"), "application/wasm")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "json"), "application/json")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "WASM"), "application/wasm", "扩展名应大小写不敏感")
        XCTAssertEqual(LoginLoopbackServer.mime(for: "bin"), "application/octet-stream")
        XCTAssertEqual(LoginLoopbackServer.mime(for: ""), "application/octet-stream")
    }

    // MARK: - 资源清单

    func testRequiredFilesMatchRuntimeAvailabilityCheck() {
        // 两处清单必须一致，否则 isAvailable 通过了服务却缺文件。
        XCTAssertEqual(
            Set(LoginLoopbackServer.requiredFiles),
            Set(["sap.wasm", "unicorn_x86.js", "wasm_exec.js", "bridge.mjs", "crypto-api.mjs", "crypto-worker.js"])
        )
        for name in LoginLoopbackServer.requiredFiles {
            XCTAssertTrue(
                name.hasSuffix(".mjs") || name.hasSuffix(".js") || name.hasSuffix(".wasm"),
                "\(name) 应是脚本或 WASM"
            )
        }
    }

    // MARK: - 错误文案

    func testServerStartErrorHasReadableDescription() {
        let text = LoginRuntimeError.serverStartFailed("端口被占用").errorDescription ?? ""
        XCTAssertTrue(text.contains("本地服务"), "应指出是本地服务启动失败，实际：\(text)")
        XCTAssertTrue(text.contains("端口被占用"))
    }
}
