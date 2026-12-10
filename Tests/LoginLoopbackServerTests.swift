import Network
import XCTest
@testable import TFRelay

/// 登录运行时本地回环 HTTP 服务的离线测试。
///
/// 这里验证的是「服务能不能正确提供资源」与「会不会越权」，
/// 不涉及 WKWebView 是否真的把它当安全上下文（那需要真机）。
final class LoginLoopbackServerTests: XCTestCase {

    /// 纯逻辑测试不需要真实目录；只有套接字测试才建临时目录。
    private func makeTempRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("tfrelay-loopback-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data("export const initialize = () => {};".utf8)
            .write(to: root.appendingPathComponent("bridge.mjs"))
        try Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00])
            .write(to: root.appendingPathComponent("sap.wasm"))
        try Data("console.log('worker');".utf8)
            .write(to: root.appendingPathComponent("crypto-worker.js"))
        return root
    }

    // MARK: - 请求首行解析（纯逻辑，离线可验证）

    private func requestLine(_ text: String) -> (method: String, path: String)? {
        LoginLoopbackServer.parseRequestLine(Data(text.utf8))
    }

    func testParsesGetRequest() {
        let parsed = requestLine("GET /bridge.mjs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        XCTAssertEqual(parsed?.method, "GET")
        XCTAssertEqual(parsed?.path, "/bridge.mjs")
    }

    func testParsesPostRequest() {
        XCTAssertEqual(requestLine("POST /bridge.mjs HTTP/1.1\r\n\r\n")?.method, "POST")
    }

    func testStripsQueryString() {
        XCTAssertEqual(requestLine("GET /sap.wasm?v=2 HTTP/1.1\r\n\r\n")?.path, "/sap.wasm")
    }

    func testPercentDecodesPath() {
        XCTAssertEqual(requestLine("GET /%62ridge.mjs HTTP/1.1\r\n\r\n")?.path, "/bridge.mjs")
        XCTAssertEqual(requestLine("GET /a%2Fb HTTP/1.1\r\n\r\n")?.path, "/a/b")
    }

    func testRejectsMalformedRequestLine() {
        for bad in ["", "GET\r\n\r\n", "\r\n\r\n", "GET"] {
            XCTAssertNil(requestLine(bad), "\(bad.debugDescription) 应当返回 nil")
        }
    }

    // MARK: - 路径解析（纯逻辑，离线可验证）

    func testResolvesRootToIndex() {
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName("/"), "index.html")
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName(""), "index.html")
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName("/index.html"), "index.html")
    }

    func testResolvesNormalPaths() {
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName("/bridge.mjs"), "bridge.mjs")
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName("/sap.wasm"), "sap.wasm")
        XCTAssertEqual(LoginLoopbackServer.resolveResourceName("bridge.mjs"), "bridge.mjs")
    }

    /// 目录穿越必须被拒绝——这是唯一的安全边界，纯逻辑就能钉死。
    func testRejectsDirectoryTraversal() {
        for path in ["/../secret.txt", "/a/../../secret", "/..%2fsecret", "/%2e%2e/secret"] {
            // %2e%2e 已被 parseRequestLine 解码为 ..，这里直接测 resolve。
            let decoded = path.removingPercentEncoding ?? path
            XCTAssertNil(
                LoginLoopbackServer.resolveResourceName(decoded),
                "\(path) 应当被拒绝"
            )
        }
    }

    func testRejectsEmptyAndAbsoluteNames() {
        XCTAssertNil(LoginLoopbackServer.resolveResourceName("//"))
    }

    // MARK: - 启动

    // MARK: - 启动

    func testStartsOnLoopbackAndReportsBaseURL() throws {
        let server = LoginLoopbackServer(root: try makeTempRoot())
        defer { server.stop() }
        let base = try server.start()

        XCTAssertEqual(base.scheme, "http")
        XCTAssertEqual(base.host, "127.0.0.1", "必须只监听回环，不暴露给局域网")
        XCTAssertGreaterThan(Int(base.port ?? 0), 0)
        XCTAssertEqual(Int(server.port), base.port ?? 0)
    }

    func testEachStartGetsItsOwnPort() throws {
        let first = LoginLoopbackServer(root: try makeTempRoot())
        let second = LoginLoopbackServer(root: try makeTempRoot())
        defer { first.stop(); second.stop() }
        let firstURL = try first.start()
        let secondURL = try second.start()
        XCTAssertNotEqual(firstURL.port, secondURL.port)
    }

    func testStopReleasesPort() throws {
        let server = LoginLoopbackServer(root: try makeTempRoot())
        _ = try server.start()
        XCTAssertGreaterThan(server.port, 0)
        server.stop()
        XCTAssertEqual(server.port, 0, "停止后端口应清零")
    }

    func testStopIsIdempotent() throws {
        let server = LoginLoopbackServer(root: try makeTempRoot())
        _ = try server.start()
        server.stop()
        server.stop()
        XCTAssertEqual(server.port, 0)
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
