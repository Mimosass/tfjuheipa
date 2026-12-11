import Foundation
import Network

/// 登录运行时的本地回环 HTTP 服务。
///
/// 为什么不用 `WKURLSchemeHandler`：源项目 `src/accounts/login/runtime.ts` 用的是
/// `http://127.0.0.1:<port>/`。这不是随意选择——`import('/bridge.mjs')` 的动态模块加载、
/// Web Worker 与 WebAssembly 都要求**安全上下文**；自定义 scheme 是否被 WKWebView
/// 视为安全上下文在 iOS 27 上没有文档保证，一旦不被认可，WASM/Worker 会静默失败。
/// 回环 HTTP 是源项目已验证可行的路径，这里沿用它以消除该风险。
///
/// 只监听 127.0.0.1 的随机端口，不接受外部连接；进程结束即释放。
final class LoginLoopbackServer: @unchecked Sendable {
    private let root: URL
    private let queue = DispatchQueue(label: "tfrelay.login.loopback")
    private var listener: NWListener?
    private(set) var port: UInt16 = 0

    private let lock = NSLock()
    private var connections: [ObjectIdentifier: NWConnection] = [:]

    init(root: URL) {
        self.root = root
    }

    /// 需要的资源清单：与 WebLoginRuntime.isAvailable 保持一致。
    static let requiredFiles = [
        "sap.wasm", "unicorn_x86.js", "wasm_exec.js",
        "bridge.mjs", "crypto-api.mjs", "crypto-worker.js"
    ]

    /// 启动并返回根地址。失败抛出明确错误，不伪装成功。
    func start() throws -> URL {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        params.acceptLocalOnly = true
        if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
        }

        let listener = try NWListener(using: params)
        self.listener = listener

        let ready = DispatchSemaphore(value: 0)
        var startError: Error?
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.port = listener.port?.rawValue ?? 0
                ready.signal()
            case .failed(let error), .waiting(let error):
                startError = error
                ready.signal()
            case .cancelled:
                ready.signal()
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }
        listener.start(queue: queue)

        guard ready.wait(timeout: .now() + 10) == .success else {
            throw LoginRuntimeError.serverStartFailed("启动超时")
        }
        if let startError {
            throw LoginRuntimeError.serverStartFailed(startError.localizedDescription)
        }
        guard port > 0 else {
            throw LoginRuntimeError.serverStartFailed("未分配到端口")
        }
        return URL(string: "http://127.0.0.1:\(port)/")!
    }

    func stop() {
        lock.lock()
        let open = connections.values
        connections.removeAll()
        lock.unlock()
        for connection in open { connection.cancel() }
        listener?.cancel()
        listener = nil
        port = 0
    }

    // MARK: 连接处理

    private func accept(_ connection: NWConnection) {
        let key = ObjectIdentifier(connection)
        lock.lock()
        connections[key] = connection
        lock.unlock()

        // 必须等连接进入 .ready 才开始读：iOS 上过早调用 receive 不会收到数据，
        // 表现为请求被丢弃、客户端拿到 0 字节。
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.receiveRequest(connection)
            case .cancelled, .failed:
                self?.lock.lock()
                self?.connections.removeValue(forKey: key)
                self?.lock.unlock()
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    /// 读满一个 HTTP 请求头（以空行结束）。请求体我们不需要。
    private func receiveRequest(_ connection: NWConnection) {
        var buffer = Data()
        func pump() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    buffer.append(data)
                    if let headerEnd = Self.headerEnd(in: buffer) {
                        let header = buffer.subdata(in: buffer.startIndex ..< buffer.startIndex + headerEnd)
                        self.respond(to: header, on: connection)
                        return
                    }
                    // 头部超过 64 KiB 视为异常请求。
                    if buffer.count > 64 * 1024 {
                        Self.send(status: 400, mime: "text/plain", body: Data("bad request".utf8), on: connection)
                        return
                    }
                }
                if isComplete || error != nil {
                    self.lock.lock()
                    self.connections.removeValue(forKey: ObjectIdentifier(connection))
                    self.lock.unlock()
                    connection.cancel()
                    return
                }
                pump()
            }
        }
        pump()
    }

    private static func headerEnd(in data: Data) -> Int? {
        let terminator = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: terminator) else { return nil }
        return range.lowerBound
    }

    /// 解析请求首行，返回方法与路径。供离线测试。
    static func parseRequestLine(_ header: Data) -> (method: String, path: String)? {
        guard let text = String(data: header, encoding: .utf8),
              let firstLine = text.components(separatedBy: "\r\n").first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let rawPath = parts[1].split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
        return (String(parts[0]), rawPath.removingPercentEncoding ?? rawPath)
    }

    /// 把请求路径解析为资源名；`nil` 表示必须拒绝（穿越、绝对路径、空）。
    static func resolveResourceName(_ path: String) -> String? {
        let normalized = path.isEmpty || path == "/" ? "/index.html" : path
        let name = normalized.hasPrefix("/") ? String(normalized.dropFirst()) : normalized
        guard !name.contains(".."), !name.hasPrefix("/"), !name.isEmpty else { return nil }
        return name
    }

    private func respond(to header: Data, on connection: NWConnection) {
        guard let (method, path) = Self.parseRequestLine(header) else {
            Self.send(status: 400, mime: "text/plain", body: Data("bad request".utf8), on: connection)
            return
        }
        guard method == "GET" else {
            Self.send(status: 405, mime: "text/plain", body: Data("method not allowed".utf8), on: connection)
            return
        }
        // resolveResourceName 已含目录穿越拒绝。
        guard let name = Self.resolveResourceName(path) else {
            Self.send(status: 400, mime: "text/plain", body: Data("bad path".utf8), on: connection)
            return
        }

        if name == "index.html" {
            Self.send(status: 200, mime: "text/html", body: Data(Self.bootstrapHTML.utf8), on: connection)
            return
        }

        let file = root.appendingPathComponent(name)
        guard let data = try? Data(contentsOf: file) else {
            Self.send(status: 404, mime: "text/plain", body: Data("not found".utf8), on: connection)
            return
        }
        Self.send(status: 200, mime: Self.mime(for: file.pathExtension), body: data, on: connection)
    }

    private static func send(status: Int, mime: String, body: Data, on connection: NWConnection) {
        var head = "HTTP/1.1 \(status) \(Self.reason(status))\r\n"
        head += "Content-Type: \(mime)\r\n"
        head += "Content-Length: \(body.count)\r\n"
        head += "Cache-Control: no-store\r\n"
        head += "Connection: close\r\n\r\n"
        var payload = Data(head.utf8)
        payload.append(body)
        connection.send(content: payload, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private static func reason(_ status: Int) -> String {
        switch status {
        case 200: return "OK"
        case 400: return "Bad Request"
        case 404: return "Not Found"
        case 405: return "Method Not Allowed"
        default: return "Error"
        }
    }

    static func mime(for ext: String) -> String {
        switch ext.lowercased() {
        case "html": return "text/html"
        case "js", "mjs": return "text/javascript"
        case "wasm": return "application/wasm"
        case "json": return "application/json"
        case "css": return "text/css"
        default: return "application/octet-stream"
        }
    }

    /// 引导页：只负责给出同源安全上下文，真正的逻辑在 bridge.mjs。
    static let bootstrapHTML = #"""
    <!doctype html>
    <html><head><meta charset="utf-8"><title>登录运行时</title></head>
    <body><script type="module">void 0;</script></body></html>
    """#
}
