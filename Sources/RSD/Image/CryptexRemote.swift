import Foundation

// MARK: - cryptexd 远端例程

// 对应源项目 src/rsd/developerImage/cryptexRemote.ts。
// 走 HTTP/2 + XPC：每个 routine 用独立连接；install 的请求与 5 份文件共用同一连接。
// 连接顺序与源实现一致，不能改：settings → windowUpdate → stream1 → stream3
// → 0x201@1 → 0x400001@3 → waitForSettings。

enum CryptexRemote {
    static let serviceName = "com.apple.security.cryptexd.remote"

    /// 打开一条 cryptexd 连接并完成前置握手，返回底层 HTTP/2 客户端。
    static func open(tunnel: RSDTunnel) async throws -> Http2Client {
        let services = try await tunnel.listServices(refresh: true, timeout: 10)
        guard let service = services.first(where: { $0.name == serviceName }) else {
            throw CryptexRemoteError.serviceMissing
        }
        let channel = try await tunnel.makeChannel(port: service.port)
        guard let http2 = channel as? Http2XPCChannel else {
            throw CryptexRemoteError.unsupportedTransport
        }

        let client = http2.client
        try await client.sendSettings([
            (Setting.MaxConcurrentStreams, 100),
            (Setting.InitialWindowSize, 1_048_576)
        ])
        try await client.sendWindowUpdate(1_048_576 - 65_535, 0)
        try await client.openStream(1)
        try await client.sendDataControlled(try encodeXpcMessage(1, 0, .dictionary([])), streamId: 1)
        try await client.openStream(3)
        try await client.sendDataControlled(try encodeXpcMessage(0x00000201, 0), streamId: 1)
        try await client.sendDataControlled(try encodeXpcMessage(0x00400001, 0), streamId: 3)
        try await client.waitForSettings()
        return client
    }

    /// 读一条非空 XPC 响应体：空 body 与空字典都跳过。
    static func readMessage(_ client: Http2Client, buffer: inout Data) async throws -> XpcValue {
        while true {
            if !buffer.isEmpty, let decoded = try? decodeXpcMessage(buffer) {
                buffer.removeFirst(decoded.consumed)
                guard let body = decoded.message.body else { continue }
                if case .dictionary(let pairs) = body, pairs.isEmpty { continue }
                return body
            }
            let chunk = try await client.readData(3)
            if buffer.count + chunk.count > 1_048_576 { throw CryptexRemoteError.responseTooLarge }
            buffer.append(chunk)
        }
    }

    /// 调一个例程并返回 `argv`。
    static func request(_ client: Http2Client, routine: String, argv: [(String, XpcValue)]) async throws -> XpcValue? {
        let body = XpcValue.dictionary([
            ("routine", .string(routine)),
            ("argv", .dictionary(argv))
        ])
        try await client.sendDataControlled(try encodeXpcMessage(0x00010101, 1, body), streamId: 1)
        var buffer = Data()
        return try unwrap(routine, try await readMessage(client, buffer: &buffer))
    }

    /// install：请求与 5 条文件传输流共用同一连接。
    static func install(
        _ client: Http2Client,
        properties: [(String, XpcValue)],
        transfers: [(name: String, bytes: Data)],
        isCancelled: () -> Bool,
        progress: (Int, Int, String) -> Void
    ) async throws {
        var argv = properties
        var total = 0
        for (index, transfer) in transfers.enumerated() {
            let described = try XpcFileTransfer(transferId: UInt64(index + 1), size: UInt64(transfer.bytes.count))
            argv.append((transfer.name, .fileTransfer(described)))
            total += transfer.bytes.count
        }
        let body = XpcValue.dictionary([
            ("routine", .string("install")),
            ("argv", .dictionary(argv))
        ])
        try await client.sendDataControlled(try encodeXpcMessage(0x00010101, 1, body), streamId: 1)

        var completed = 0
        progress(0, total, "")
        for (index, transfer) in transfers.enumerated() {
            if isCancelled() { throw CryptexRemoteError.cancelled }
            let stream = UInt32(5 + index * 2)
            try await client.openStream(stream)
            try await client.sendDataControlled(
                try encodeXpcMessage(0x00100001, UInt64(index + 1)),
                streamId: stream
            )
            var offset = 0
            while offset < transfer.bytes.count {
                if isCancelled() { throw CryptexRemoteError.cancelled }
                let end = min(offset + 16_384, transfer.bytes.count)
                try await client.sendDataControlled(
                    transfer.bytes.subdata(in: transfer.bytes.startIndex + offset ..< transfer.bytes.startIndex + end),
                    streamId: stream
                ) { bytes in
                    progress(completed + bytes, total, transfer.name)
                }
                offset = end
            }
            try await client.finishStream(stream)
            completed += transfer.bytes.count
            progress(completed, total, transfer.name)
        }

        // 安装完成后设备再回一条结果。
        var buffer = Data()
        _ = try await readMessage(client, buffer: &buffer)
    }

    /// 设备响应里 `cferr` / `error` 是明确失败；缺 `argv` 也算失败。
    static func unwrap(_ routine: String, _ value: XpcValue) throws -> XpcValue? {
        guard case .dictionary(let pairs) = value else { throw CryptexRemoteError.invalidResponse(routine) }
        func field(_ name: String) -> XpcValue? { pairs.first { $0.key == name }?.value }

        if let cferr = field("cferr"), case .dictionary(let errorPairs) = cferr {
            let domain = errorPairs.first { $0.key == "cferr_domain" }?.value.stringValue ?? "unknown"
            let code = errorPairs.first { $0.key == "cferr_code" }.map { describe($0.value) } ?? "unknown"
            throw CryptexRemoteError.routineFailed(routine, "\(domain) / \(code)")
        }
        if let error = field("error"), !isZero(error) {
            throw CryptexRemoteError.routineFailed(routine, "设备错误")
        }
        if field("error") == nil, field("argv") == nil {
            throw CryptexRemoteError.invalidResponse(routine)
        }
        return field("argv")
    }

    private static func isZero(_ value: XpcValue) -> Bool {
        switch value {
        case .int64(let number): return number == 0
        case .uint64(let number): return number.value == 0
        case .null: return true
        default: return false
        }
    }

    private static func describe(_ value: XpcValue) -> String {
        switch value {
        case .int64(let number): return "\(number)"
        case .uint64(let number): return "\(number.value)"
        case .string(let text): return text
        default: return "unknown"
        }
    }
}

enum CryptexRemoteError: LocalizedError {
    case serviceMissing
    case unsupportedTransport
    case responseTooLarge
    case invalidResponse(String)
    case routineFailed(String, String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .serviceMissing: return "设备没有发布 Cryptex 服务"
        case .unsupportedTransport: return "当前隧道实现不支持 Cryptex 通道"
        case .responseTooLarge: return "Cryptex 响应超过 1 MiB"
        case .invalidResponse(let routine): return "Cryptex \(routine) 响应格式无效"
        case .routineFailed(let routine, let detail): return "Cryptex \(routine) 失败（\(detail)）"
        case .cancelled: return "操作已取消"
        }
    }
}