import Foundation

// MARK: - TLS 适配

/// 把 TLS 客户端（1.2 或 1.3）当作 ByteStream 使用。
final class TLSStream: ByteStream, @unchecked Sendable {
    private let client: TLSPSKClient
    private let client12: TLS12PSKClient?
    /// 实际握手成功的协议版本，供自检与日志显示。
    let negotiated: String

    init(client: TLSPSKClient) {
        self.client = client
        self.client12 = nil
        self.negotiated = "TLS 1.3 外部 PSK"
    }

    init(client12: TLS12PSKClient) {
        self.client12 = client12
        // TLSPSKClient 只作为占位，实际读写走 client12。
        self.client = TLSPSKClient(stream: NullByteStream(), configuration: .init(
            identity: Data(),
            preSharedKey: Data(repeating: 0, count: 32)
        ))
        self.negotiated = "TLS 1.2 PSK 套件"
    }

    func read(max: Int) async throws -> Data? {
        if let client12 { return try await client12.read() }
        return try await client.read(max: max)
    }

    func write(_ data: Data) async throws {
        if let client12 { return try await client12.write(data) }
        try await client.write(data)
    }

    func close() async {
        if let client12 { await client12.close(); return }
        await client.close()
    }
}

/// 永不读写、只占位的流：TLS 1.2 路径下 TLSPSKClient 不参与通信。
private final class NullByteStream: ByteStream, @unchecked Sendable {
    func read(max: Int) async throws -> Data? { nil }
    func write(_ data: Data) async throws {}
    func close() async {}
}

// MARK: - 隧道

/// RSD 隧道的最小原生实现。
///
/// 层次：
///   普通 TCP（经 10.7.0.1 回环反射） → TLS 1.3 PSK（pair-verify 共享密钥）
///   → HTTP/2 → 服务发现（GET /，返回 plist）或 XPC 调用。
///
/// 服务连接是一次性的：设备为每次 `createListener` 只接受一条连接，因此
/// 「连接 → TLS → 用途」必须一次用对，不能试探。
final class RSDTunnelClient: RSDTunnel, @unchecked Sendable {
    let host: String
    /// 隧道端口：由 RemotePairing 的 createTcpListener 分配，服务发现就走这条连接。
    let tunnelPort: UInt16
    let preSharedKey: Data
    /// 外部 PSK 的 identity 标签。设备侧取值需要在真机上校准，见注释。
    let pskIdentity: Data

    private let lock = NSLock()
    private var closed = false
    /// 最近一次握手实际协商的协议（供自检与日志显示）。
    private(set) var negotiatedTLS = "未握手"
    /// 最近一次 CDTunnel 握手响应摘要（诊断用）。
    private(set) var tunnelResponseSummary = "无"

    init(host: String, tunnelPort: UInt16, preSharedKey: Data, pskIdentity: Data) {
        self.host = host
        self.tunnelPort = tunnelPort
        self.preSharedKey = preSharedKey
        self.pskIdentity = pskIdentity
    }

    // MARK: 连接

    /// 建立 TLS 通道。
    ///
    /// ## 路径选择
    ///
    /// RSD 隧道实测用的是 **TLS 1.2 + PSK 套件**（`TLS_PSK_WITH_AES_128_GCM_SHA256`）：
    /// 真机抓包显示设备回 `15 03 01 00 02 02 46`——7 字节 alert、记录版本 0x0301、
    /// 没有 ServerHello。RFC 8446 §5.1 要求 TLS 1.3 实现的记录头必须是 0x0303，
    /// 所以设备不是 TLS 1.3 栈。
    ///
    /// 因此 TLS 1.2 优先；失败时回落 TLS 1.3 外部 PSK（保留那套实现，
    /// 未来设备或场景可能用到）。两条路径共享同一个 PSK。
    /// 建立完整隧道：TLS 握手 → CDTunnel 握手。
    ///
    /// `createTcpListener` 分配的端口是**隧道传输层**入口，不是 RSD 服务入口：
    /// TLS 握手之后必须先发 CDTunnel 握手包（`clientHandshakeRequest`）建立网络接口，
    /// 然后才能在隧道之上跑 RemoteXPC。
    ///
    /// 真机实测：跳过这一步直接发 HTTP/2 前导，设备一个字节都不回
    /// （抓包：发出 195 字节，收到 0 字节）。
    private func openTunnelStream(
        port: UInt16,
        timeoutMs: Int = 8000
    ) async throws -> (stream: TLSStream, stack: TunnelTCPStack, tunnel: CDTunnelHandshake.Established) {
        let stream = try await openTLS(port: port, timeoutMs: timeoutMs)
        do {
            let tunnel = try await ReliableTimeout.run(
                seconds: 10,
                onTimeout: { await stream.close() }
            ) {
                try await CDTunnelHandshake.perform(on: stream)
            }

            // RSD 服务在隧道**内**的 IPv6 地址上，不在传输层端口上。
            let serverAddress = tunnel.raw["serverAddress"] as? String ?? ""
            let serverRSDPort = Self.uint16(tunnel.raw["serverRSDPort"]) ?? 0
            guard !serverAddress.isEmpty, serverRSDPort > 0 else {
                throw RSDTunnelError.malformedResponse(
                    "CDTunnel 响应缺少 serverAddress/serverRSDPort"
                )
            }

            lock.lock()
            tunnelResponseSummary = "address=\(tunnel.address) mtu=\(tunnel.mtu) "
                + "serverAddress=\(serverAddress) serverRSDPort=\(serverRSDPort)"
            lock.unlock()

            // 在隧道内建立 TCP 连接：SYN → SYN+ACK → ACK。
            let stack = try TunnelTCPStack(
                stream: stream,
                configuration: .init(
                    localAddress: tunnel.address,
                    remoteAddress: serverAddress,
                    remotePort: serverRSDPort
                )
            )
            try await ReliableTimeout.run(
                seconds: 10,
                onTimeout: { await stream.close() }
            ) {
                try await stack.connect()
            }
            return (stream, stack, tunnel)
        } catch {
            await stream.close()
            throw RSDTunnelError.tlsHandshake(
                "隧道建立失败：\(error.localizedDescription)"
            )
        }
    }

    /// 从 JSON 值取 UInt16 端口（可能是 NSNumber / Int / String）。
    private static func uint16(_ value: Any?) -> UInt16? {
        if let number = value as? NSNumber {
            let int = number.intValue
            return (0 ... 65535).contains(int) ? UInt16(int) : nil
        }
        if let int = value as? Int {
            return (0 ... 65535).contains(int) ? UInt16(int) : nil
        }
        if let text = value as? String, let int = Int(text) {
            return (0 ... 65535).contains(int) ? UInt16(int) : nil
        }
        return nil
    }

    private func openTLS(port: UInt16, timeoutMs: Int = 8000) async throws -> TLSStream {
        var lastError: Error?

        // 1. TLS 1.2 + PSK 套件（实测路径）
        do {
            let tcp = try await TCPByteStream.connect(host: host, port: port, timeoutMs: timeoutMs)
            let client = TLS12PSKClient(
                stream: tcp,
                configuration: .init(
                    preSharedKey: preSharedKey,
                    identity: Data(),  // RFC 4279 允许为空
                    serverName: nil
                )
            )
            do {
                try await client.handshake()
                lock.lock(); negotiatedTLS = "TLS 1.2 PSK 套件（0x00A8）"; lock.unlock()
                return TLSStream(client12: client)
            } catch {
                await tcp.close()
                lastError = error
            }
        } catch {
            lastError = error
        }

        // 2. 回落 TLS 1.3 外部 PSK
        do {
            let tcp = try await TCPByteStream.connect(host: host, port: port, timeoutMs: timeoutMs)
            let client = TLSPSKClient(
                stream: tcp,
                configuration: .init(
                    identity: pskIdentity,
                    preSharedKey: preSharedKey,
                    serverName: nil
                )
            )
            do {
                try await client.handshake()
                lock.lock(); negotiatedTLS = "TLS 1.3 外部 PSK"; lock.unlock()
                return TLSStream(client: client)
            } catch {
                await tcp.close()
                throw RSDTunnelError.tlsHandshake(
                    "TLS 1.2 失败（\(lastError?.localizedDescription ?? "未知")）；"
                        + "TLS 1.3 回落也失败（\(error.localizedDescription)）"
                )
            }
        } catch let error as RSDTunnelError {
            throw error
        } catch {
            throw RSDTunnelError.tlsHandshake(
                "TLS 1.2 失败（\(lastError?.localizedDescription ?? "未知")）；"
                    + "TLS 1.3 回落连接失败（\(error.localizedDescription)）"
            )
        }
    }

    // MARK: 服务发现

    /// 读取设备服务表。
    /// RSD 的发现请求是 HTTP/2 `GET /`，响应体是二进制 plist（含 Services 字典）。
    func listServices(refresh: Bool = true, timeout: TimeInterval = 10) async throws -> [RSDService] {
        guard !closed else { throw RSDTunnelError.closed }

        // 先建一次隧道拿到 CDTunnel 参数；之后每个握手变体各建一条独立 TCP 连接，
        // 互不污染（隧道内可以多次建连）。
        let (firstStream, firstStack, established) = try await openTunnelStream(port: tunnelPort)
        lock.lock()
        negotiatedTLS = "TLS 1.2 PSK + CDTunnel(\(established.address)) + TCP"
        lock.unlock()

        let serverAddress = established.raw["serverAddress"] as? String ?? ""
        let serverRSDPort = Self.uint16(established.raw["serverRSDPort"]) ?? 0
        let localAddress = established.address

        // 逐个尝试握手组合；每个变体一条新的 TCP 连接。
        var attempts: [RemoteXPCHandshake.Attempt] = []
        defer {
            Task {
                await firstStack.close()
                await firstStream.close()
            }
        }
        // **整段必须有硬期限**：8 个变体 × (TCP 建连 + 握手) 最坏可达上百秒，
        // 真机实测自检跑了两分钟还没结束。timeout 参数此前根本没被使用。
        //
        // 预算分配：总期限 timeout，单个变体最多 timeout/4，
        // 且 TCP 建连与握手各自再受同一期限约束（超时立即返回，不等 body）。
        let perVariant = max(1, timeout / 4)
        do {
            let result = try await ReliableTimeout.run(
                seconds: timeout,
                onTimeout: { await firstStream.close() }
            ) {
                try await RemoteXPCHandshake.performTryingVariants(
                    makeStream: { [weak self] in
                        guard let self else { throw RSDTunnelError.closed }
                        // 每条连接复用已建立的 TLS + CDTunnel，在其上新建 TCP。
                        let stack = try TunnelTCPStack(
                            stream: firstStream,
                            configuration: .init(
                                localAddress: localAddress,
                                remoteAddress: serverAddress,
                                remotePort: serverRSDPort,
                                timeout: perVariant
                            )
                        )
                        // TCP 三次握手也必须有期限——connect() 内部轮询，
                        // 但外层再包一层保证绝不挂死。
                        try await ReliableTimeout.run(
                            seconds: perVariant,
                            onTimeout: { await firstStream.close() }
                        ) {
                            try await stack.connect()
                        }
                        return TunnelTCPStream(stack: stack)
                    },
                    timeout: perVariant,
                    onAttempt: { attempt in
                        attempts.append(attempt)
                    }
                )
            }
            return try Self.parseServices(from: result.peerInfo)
        } catch {
            let tried = attempts.map { "\($0.name)→\($0.outcome)" }.joined(separator: "；")
            throw RSDTunnelError.malformedResponse(
                "\(error.localizedDescription)"
                    + "（逐个尝试：\(tried.isEmpty ? "无" : tried)"
                    + "；CDTunnel：\(tunnelResponseSummary)）"
            )
        }
    }

    /// 从 peer_info 解析服务表。
    ///
    /// 结构：`peer_info.Services[name].Port`（参考实现 `_require_peer_info()["Services"][name]`）。
    static func parseServices(from peerInfo: [String: Any]) throws -> [RSDService] {
        guard let services = peerInfo["Services"] as? [String: Any] else {
            // 报告实际有哪些键：设备可能把服务表放在别处，或 peer_info 还没收全。
            let keys = peerInfo.keys.sorted()
            let shown = keys.prefix(12).map { $0.isEmpty ? "<空键>" : $0 }.joined(separator: ", ")
            throw RSDTunnelError.malformedResponse(
                "peer_info 里没有 Services 键（\(peerInfo.count) 个条目："
                    + "\(keys.isEmpty ? "无" : shown)\(keys.count > 12 ? " …" : "")）"
            )
        }
        var result: [RSDService] = []
        for (name, value) in services {
            guard let entry = value as? [String: Any] else { continue }
            let port = (entry["Port"] as? NSNumber)?.intValue
                ?? (entry["Port"] as? Int)
                ?? 0
            guard port > 0, port <= 65535 else { continue }
            result.append(RSDService(name: name, port: UInt16(port)))
        }
        return result.sorted { $0.name < $1.name }
    }

    /// 在给定的已连接流上做一次 HTTP/2 服务发现。
    static func discoveryRequest(client: ByteStream, timeout: TimeInterval) async throws -> Data {
        // 连接前导 + 一个空 SETTINGS。
        try await writeAll(client, HTTP2.preface)
        try await writeAll(client, HTTP2.frame(FrameType.Settings, 0, 0, Data()))

        // HEADERS：HPACK 静态表索引 2 = :method GET，4 = :path /，END_HEADERS|END_STREAM。
        // HPACK 静态表：索引 2 = :method GET，索引 4 = :path /。
        let headers = Data([0x82, 0x84])
        let endHeadersEndStream: UInt8 = 0x05
        try await writeAll(client, HTTP2.frame(FrameType.Headers, endHeadersEndStream, 1, headers))

        let reader = BufferedReader(client)
        var body = Data()
        let deadline = Date().addingTimeInterval(timeout)

        while Date() < deadline {
            let header = try await reader.readExact(9)
            let length = (Int(header[header.startIndex]) << 16)
                | (Int(header[header.startIndex + 1]) << 8)
                | Int(header[header.startIndex + 2])
            let type = header[header.startIndex + 3]
            let flags = header[header.startIndex + 4]
            guard length <= 1_048_576 else { throw RSDTunnelError.malformedResponse("帧过大") }
            let payload = length == 0 ? Data() : try await reader.readExact(length)

            switch type {
            case FrameType.Data:
                body.append(payload)
                if flags & 0x01 != 0 { return body }
            case FrameType.Headers:
                if flags & 0x01 != 0 { return body }
            case FrameType.Settings:
                if flags & 0x01 == 0 {
                    // 回 ACK。
                    try await writeAll(client, HTTP2.frame(FrameType.Settings, 0x01, 0, Data()))
                }
            case FrameType.GoAway:
                throw RSDTunnelError.malformedResponse("设备发出 GOAWAY")
            case FrameType.RstStream:
                throw RSDTunnelError.malformedResponse("设备重置了服务发现流")
            default:
                break
            }
        }
        if body.isEmpty { throw RSDTunnelError.timeout("服务发现") }
        return body
    }

    static func parseServices(_ body: Data) throws -> [RSDService] {
        guard let plist = try? PropertyListSerialization.propertyList(from: body, options: [], format: nil) as? [String: Any],
              let services = plist["Services"] as? [String: Any] else {
            throw RSDTunnelError.malformedResponse("服务表不是有效 plist")
        }
        var result: [RSDService] = []
        for (name, value) in services {
            guard let entry = value as? [String: Any] else { continue }
            let port = (entry["Port"] as? NSNumber)?.intValue ?? 0
            guard port > 0, port <= 65535 else { continue }
            result.append(RSDService(name: name, port: UInt16(port)))
        }
        return result.sorted { $0.name < $1.name }
    }

    // MARK: XPC 通道

    /// 针对某个服务端口建立 XPC 通道（新连接 → TLS → HTTP/2）。
    func makeChannel(port: UInt16) async throws -> RSDXPCChannel {
        guard !closed else { throw RSDTunnelError.closed }
        let stream = try await openTLS(port: port)
        do {
            let client = try await Http2Client.create(stream, cancelled: { self.closed })
            try await client.sendSettings([
                (Setting.MaxConcurrentStreams, 100),
                (Setting.InitialWindowSize, 1_048_576)
            ])
            try await client.sendWindowUpdate(983041, 0)
            try await client.openStream(1)
            try await client.openStream(3)
            return Http2XPCChannel(client: client, stream: stream)
        } catch {
            await stream.close()
            throw error
        }
    }

    func close() async {
        lock.lock()
        closed = true
        lock.unlock()
    }
}

// MARK: - HTTP/2 通道

/// 把 Http2Client 包装成 RSDXPCChannel。
final class Http2XPCChannel: RSDXPCChannel, @unchecked Sendable {
    /// 底层 HTTP/2 客户端。Cryptex 需要在同一连接上自己开多条流（5,7,9,11,13），
    /// 因此在这里开放只读访问，而不是绕过这个通道另建连接。
    let client: Http2Client
    let stream: TLSStream

    init(client: Http2Client, stream: TLSStream) {
        self.client = client
        self.stream = stream
    }

    func send(_ data: Data, stream: UInt32) async throws {
        try await client.sendData(data, streamId: stream)
    }

    func readData(max: Int) async throws -> Data {
        try await client.readData(1)
    }

    func close() async {
        await stream.close()
    }
}

// MARK: - 错误

enum RSDTunnelError: LocalizedError {
    case closed
    case tlsHandshake(String)
    case malformedResponse(String)
    case timeout(String)

    var errorDescription: String? {
        switch self {
        case .closed: return "隧道已关闭"
        case .tlsHandshake(let message): return "TLS-PSK 握手失败：\(message)"
        case .malformedResponse(let message): return "隧道响应无效：\(message)"
        case .timeout(let stage): return "\(stage)超时"
        }
    }
}