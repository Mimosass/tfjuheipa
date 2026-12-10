import Foundation
import WebKit

// MARK: - 登录运行时（WASM）

// 对应源项目 assets/store-login/* 与 src/accounts/login/runtime.ts：
// 用 WKWebView 承载 bridge.mjs，页面与资源由自定义 scheme 从包内提供，
// AMD/SAP 计算跑在页面里的 Web Worker（sap.wasm + unicorn 模拟 x86）。
//
// 与源实现的差异：源项目起了一个本地 HTTP 服务；这里改用 WKURLSchemeHandler，
// 因为 App 内没必要真的监听端口。scheme 固定 tflogin://local/。

enum LoginRuntimeError: LocalizedError {
    case resourceMissing(String)
    case loadFailed(String)
    case scriptFailed(String)
    case closed
    case cancelled

    var errorDescription: String? {
        switch self {
        case .resourceMissing(let name): return "缺少登录运行时资源：\(name)"
        case .loadFailed(let message): return "登录运行时加载失败：\(message)"
        case .scriptFailed(let message): return "登录运行时脚本失败：\(message)"
        case .closed: return "登录运行时已结束，请重试"
        case .cancelled: return "已取消登录"
        }
    }
}

// MARK: - scheme 服务

/// 把包内 StoreLogin 目录按路径提供出去；`/` 返回引导页。
final class LoginSchemeHandler: NSObject, WKURLSchemeHandler {
    static let scheme = "tflogin"
    static let host = "local"

    private let root: URL?
    private let lock = NSLock()
    private var active: Set<ObjectIdentifier> = []

    init(root: URL?) {
        self.root = root
    }

    func webView(_ webView: WKWebView, start urlSchemeTask: any WKURLSchemeTask) {
        lock.lock(); active.insert(ObjectIdentifier(urlSchemeTask)); lock.unlock()

        guard let url = urlSchemeTask.request.url else {
            finish(urlSchemeTask, status: 400, data: Data(), mime: "text/plain")
            return
        }

        let path = url.path.isEmpty || url.path == "/" ? "/index.html" : url.path
        if path == "/index.html" {
            finish(urlSchemeTask, status: 200, data: Data(Self.bootstrapHTML.utf8), mime: "text/html")
            return
        }

        guard let root else {
            finish(urlSchemeTask, status: 404, data: Data(), mime: "text/plain")
            return
        }

        let name = path.hasPrefix("/") ? String(path.dropFirst()) : path
        guard !name.contains(".."), !name.hasPrefix("/") else {
            finish(urlSchemeTask, status: 400, data: Data(), mime: "text/plain")
            return
        }

        let file = root.appendingPathComponent(name)
        guard let data = try? Data(contentsOf: file) else {
            finish(urlSchemeTask, status: 404, data: Data(), mime: "text/plain")
            return
        }
        finish(urlSchemeTask, status: 200, data: data, mime: Self.mime(for: file.pathExtension))
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: any WKURLSchemeTask) {
        lock.lock(); active.remove(ObjectIdentifier(urlSchemeTask)); lock.unlock()
    }

    private func finish(_ task: any WKURLSchemeTask, status: Int, data: Data, mime: String) {
        lock.lock()
        let stillActive = active.contains(ObjectIdentifier(task))
        lock.unlock()
        guard stillActive else { return }

        let response = HTTPURLResponse(
            url: task.request.url ?? URL(string: "\(Self.scheme)://\(Self.host)/")!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: [
                "Content-Type": mime,
                "Content-Length": "\(data.count)",
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*"
            ]
        )!
        task.didReceive(response)
        task.didReceive(data)
        task.didFinish()

        lock.lock(); active.remove(ObjectIdentifier(task)); lock.unlock()
    }

    private static func mime(for ext: String) -> String {
        switch ext.lowercased() {
        case "html": return "text/html"
        case "js", "mjs": return "text/javascript"
        case "wasm": return "application/wasm"
        case "json": return "application/json"
        case "css": return "text/css"
        default: return "application/octet-stream"
        }
    }

    /// 引导页：只负责给出同源上下文，真正的逻辑在 bridge.mjs。
    static let bootstrapHTML = #"""
    <!doctype html>
    <html><head><meta charset="utf-8"><title>登录运行时</title></head>
    <body><script type="module">void 0;</script></body></html>
    """#
}

// MARK: - 运行时

/// 页面内的 `window.loginRuntime` 就是 bridge.mjs 导出的对象。
@MainActor
final class WebLoginRuntime: NSObject {
    private let webView: WKWebView
    private var closed = false
    private var cancelled = false
    private let stateStore: (Any) -> Bool
    private let sapNetwork: (String, String, Data?) async throws -> (Int, Data)

    /// 资源目录：Bundle 里的 StoreLogin。
    static func resourceRoot() -> URL? {
        Bundle.main.url(forResource: "StoreLogin", withExtension: nil)
    }

    static func isAvailable() -> Bool {
        guard let root = resourceRoot() else { return false }
        let required = ["sap.wasm", "unicorn_x86.js", "wasm_exec.js", "bridge.mjs", "crypto-api.mjs", "crypto-worker.js"]
        return required.allSatisfy { FileManager.default.fileExists(atPath: root.appendingPathComponent($0).path) }
    }

    init(
        stateStore: @escaping (Any) -> Bool,
        sapNetwork: @escaping (String, String, Data?) async throws -> (Int, Data)
    ) throws {
        guard let root = Self.resourceRoot() else { throw LoginRuntimeError.resourceMissing("StoreLogin 目录") }
        for name in ["sap.wasm", "unicorn_x86.js", "wasm_exec.js", "bridge.mjs"] {
            guard FileManager.default.fileExists(atPath: root.appendingPathComponent(name).path) else {
                throw LoginRuntimeError.resourceMissing(name)
            }
        }
        self.stateStore = stateStore
        self.sapNetwork = sapNetwork

        let configuration = WKWebViewConfiguration()
        configuration.setURLSchemeHandler(LoginSchemeHandler(root: root), forURLScheme: LoginSchemeHandler.scheme)
        configuration.websiteDataStore = .nonPersistent()
        configuration.defaultWebpagePreferences.allowsContentJavaScript = true

        webView = WKWebView(frame: .zero, configuration: configuration)
        super.init()

        webView.configuration.userContentController.addScriptMessageHandler(
            WeakReplyHandler(owner: self, kind: .saveState),
            contentWorld: .page,
            name: "saveState"
        )
        webView.configuration.userContentController.addScriptMessageHandler(
            WeakReplyHandler(owner: self, kind: .sapNetwork),
            contentWorld: .page,
            name: "sapNetwork"
        )
    }

    // MARK: 启动

    func start(identity: LoginIdentity, savedState: Any?) async throws {
        let url = URL(string: "\(LoginSchemeHandler.scheme)://\(LoginSchemeHandler.host)/index.html")!
        try await load(url)

        let stateJSON: String
        if let savedState, JSONSerialization.isValidJSONObject(savedState) {
            stateJSON = String(decoding: try JSONSerialization.data(withJSONObject: savedState), as: UTF8.self)
        } else {
            stateJSON = "null"
        }
        let script = """
        window.loginRuntime = await import('/bridge.mjs');
        await loginRuntime.initialize(\(Self.json(["guid": identity.guid, "machine": identity.machine])), \(stateJSON));
        return true;
        """
        _ = try await evaluate(script)
    }

    func close() {
        guard !closed else { return }
        closed = true
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "saveState")
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "sapNetwork")
        webView.stopLoading()
        webView.loadHTMLString("", baseURL: nil)
    }

    // MARK: 调用

    /// 调用 `loginRuntime.invoke(operation, input)`，由调用方按需转型。
    func invoke(_ operation: String, _ input: String = "null") async throws -> Any? {
        guard !closed else { throw LoginRuntimeError.closed }
        return try await evaluate("return await loginRuntime.invoke('\(operation)', \(input));")
    }

    // MARK: 内部

    private func load(_ url: URL) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let box = LoadBox(continuation)
            let delegate = LoadDelegate(box: box)
            objc_setAssociatedObject(webView, &loadDelegateKey, delegate, .OBJC_ASSOCIATION_RETAIN)
            webView.navigationDelegate = delegate
            webView.load(URLRequest(url: url))
            DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
                box.finish(.failure(LoginRuntimeError.loadFailed("加载超时")))
            }
        }
    }

    private func evaluate(_ script: String) async throws -> Any? {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Any?, Error>) in
            webView.callAsyncJavaScript(script, arguments: [:], in: nil, in: .page) { result in
                switch result {
                case .success(let value): continuation.resume(returning: value)
                case .failure(let error): continuation.resume(throwing: LoginRuntimeError.scriptFailed(error.localizedDescription))
                }
            }
        }
    }

    private static func json(_ object: [String: String]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return "{}" }
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: 消息处理

    enum MessageKind {
        case saveState
        case sapNetwork
    }

    func handle(message: Any) async -> Any? {
        if let state = message as? [String: Any] {
            _ = stateStore(state)
            return true
        }
        return nil
    }

    func handleSap(_ message: Any) async -> Any? {
        guard let dict = message as? [String: Any],
              let url = dict["url"] as? String,
              let method = dict["method"] as? String else { return nil }
        guard StoreLoginProfile.sapSetupURLs.contains(url) else { return nil }
        let body = (dict["bodyBase64"] as? String).flatMap { Data(base64Encoded: $0) }
        do {
            let (status, data) = try await sapNetwork(url, method, body)
            return ["status": status, "bodyBase64": data.base64EncodedString()]
        } catch {
            return nil
        }
    }
}

// MARK: - 加载状态

private var loadDelegateKey: UInt8 = 0

private final class LoadBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
    }

    func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        guard let pending else { return }
        switch result {
        case .success: pending.resume()
        case .failure(let error): pending.resume(throwing: error)
        }
    }
}

private final class LoadDelegate: NSObject, WKNavigationDelegate {
    private let box: LoadBox

    init(box: LoadBox) {
        self.box = box
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        box.finish(.success(()))
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        box.finish(.failure(LoginRuntimeError.loadFailed(error.localizedDescription)))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        box.finish(.failure(LoginRuntimeError.loadFailed(error.localizedDescription)))
    }
}

// MARK: - 消息桥

/// WKScriptMessageHandlerWithReply 需要强引用回调，这里用弱引用回指运行时。
private final class WeakReplyHandler: NSObject, WKScriptMessageHandlerWithReply {
    enum Kind {
        case saveState
        case sapNetwork
    }

    private weak var owner: WebLoginRuntime?
    private let kind: Kind

    init(owner: WebLoginRuntime, kind: Kind) {
        self.owner = owner
        self.kind = kind
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage,
        replyHandler: @escaping (Any?, String?) -> Void
    ) {
        guard let owner else {
            replyHandler(nil, "运行时已释放")
            return
        }
        Task { @MainActor in
            let value: Any?
            switch kind {
            case .saveState: value = await owner.handle(message: message.body)
            case .sapNetwork: value = await owner.handleSap(message.body)
            }
            if let value {
                replyHandler(value, nil)
            } else {
                replyHandler(nil, "登录运行时消息处理失败")
            }
        }
    }
}