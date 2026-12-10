import Foundation
import WebKit

// MARK: - 登录运行时（WASM）

// 对应源项目 assets/store-login/* 与 src/accounts/login/runtime.ts：
// 用 WKWebView 承载 bridge.mjs，页面与资源由本地回环 HTTP 服务从包内提供，
// AMD/SAP 计算跑在页面里的 Web Worker（sap.wasm + unicorn 模拟 x86）。
//
// 加载方式与源实现一致：`http://127.0.0.1:<port>/`（源项目 src/accounts/login/runtime.ts）。
// 不用自定义 scheme 的原因：动态 import、Worker 与 WebAssembly 都要求安全上下文，
// 自定义 scheme 是否被 WKWebView 认可在 iOS 27 上没有文档保证，回环 HTTP 是已验证路径。


enum LoginRuntimeError: LocalizedError {
    case resourceMissing(String)
    case loadFailed(String)
    case scriptFailed(String)
    case serverStartFailed(String)
    case closed
    case cancelled

    var errorDescription: String? {
        switch self {
        case .resourceMissing(let name): return "缺少登录运行时资源：\(name)"
        case .loadFailed(let message): return "登录运行时加载失败：\(message)"
        case .scriptFailed(let message): return "登录运行时脚本失败：\(message)"
        case .serverStartFailed(let message): return "无法启动登录运行时本地服务：\(message)"
        case .closed: return "登录运行时已结束，请重试"
        case .cancelled: return "已取消登录"
        }
    }
}

// MARK: - 运行时

/// 页面内的 `window.loginRuntime` 就是 bridge.mjs 导出的对象。
@MainActor
final class WebLoginRuntime: NSObject {
    private let webView: WKWebView
    private let resourceRoot: URL
    private var server: LoginLoopbackServer?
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
        self.resourceRoot = root

        let configuration = WKWebViewConfiguration()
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
        guard !closed else { throw LoginRuntimeError.closed }
        // 起本地回环服务：与源项目一致，用 http://127.0.0.1 提供安全上下文。
        let server = LoginLoopbackServer(root: resourceRoot)
        let base = try server.start()
        self.server = server
        try await load(base)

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
        server?.stop()
        server = nil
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