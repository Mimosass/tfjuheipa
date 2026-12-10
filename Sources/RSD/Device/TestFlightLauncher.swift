import Foundation

// MARK: - 隧道抽象

/// RSD 服务表里的一项。
struct RSDService: Sendable, Equatable {
    var name: String
    var port: UInt16
}

/// 一条已建立的 RSD 服务连接，能收发 XPC 消息。
protocol RSDXPCChannel: AnyObject, Sendable {
    func send(_ data: Data, stream: UInt32) async throws
    func readData(max: Int) async throws -> Data
    func close() async
}

/// RSD 隧道：列出设备服务，并针对某个服务端口建立新连接。
/// 具体实现需要 TLS-PSK + HTTP/2（见 RSDTunnelClient）。
protocol RSDTunnel: AnyObject, Sendable {
    func listServices(refresh: Bool, timeout: TimeInterval) async throws -> [RSDService]
    func makeChannel(port: UInt16) async throws -> RSDXPCChannel
    func close() async
}

// MARK: - 启动 TestFlight

/// 以自定义 ServerRoot 重启 TestFlight。
///
/// 与源项目 `src/rsd/launch.ts` 一致：
/// 1. 在 appservice 连接上开两条流（1 数据、3 前置握手），
/// 2. 发送 `com.apple.coredevice.feature.launchapplication` 调用，
/// 3. 逐条读取 XPC 响应，遇到 `CoreDevice.error` 立即失败，等 `CoreDevice.output` 视为完成。
enum TestFlightLauncher {
    static let appServiceName = "com.apple.coredevice.appservice"
    static let testFlightBundle = "com.apple.TestFlight"

    /// 构造 launchapplication 的 XPC 载荷。
    static func buildRequest(serverRoot: String, deviceIdentifier: String = UUID().uuidString, invocationIdentifier: String = UUID().uuidString) throws -> XpcValue {
        let plist = Data(#"<?xml version="1.0"?><plist version="1.0"><dict/></plist>"#.utf8)
        return .dictionary([
            ("CoreDevice.CoreDeviceDDIProtocolVersion", .int64(0)),
            ("CoreDevice.action", .dictionary([])),
            ("CoreDevice.coreDeviceVersion", .dictionary([
                ("components", .array([
                    .uint64(XpcUInt64(629)),
                    .uint64(XpcUInt64(3)),
                    .uint64(XpcUInt64(0)),
                    .uint64(XpcUInt64(0)),
                    .uint64(XpcUInt64(0))
                ])),
                ("originalComponentsCount", .int64(2)),
                ("stringValue", .string("629.3"))
            ])),
            ("CoreDevice.deviceIdentifier", .string(deviceIdentifier)),
            ("CoreDevice.featureIdentifier", .string("com.apple.coredevice.feature.launchapplication")),
            ("CoreDevice.invocationIdentifier", .string(invocationIdentifier)),
            ("CoreDevice.input", .dictionary([
                ("applicationSpecifier", .dictionary([
                    ("bundleIdentifier", .dictionary([("_0", .string(testFlightBundle))]))
                ])),
                ("options", .dictionary([
                    ("arguments", .array([.string("-ServerRoot"), .string(serverRoot)])),
                    ("environmentVariables", .dictionary([])),
                    ("standardIOUsesPseudoterminals", .bool(true)),
                    ("startStopped", .bool(false)),
                    ("terminateExisting", .bool(true)),
                    ("user", .dictionary([("shortName", .string("mobile"))])),
                    ("platformSpecificOptions", .data(plist))
                ])),
                ("standardIOIdentifiers", .dictionary([]))
            ]))
        ])
    }

    /// 在已连接 appservice 的通道上执行启动。
    static func launch(
        channel: RSDXPCChannel,
        serverRoot: String,
        log: @Sendable (String) -> Void = { _ in },
        cancelled: () -> Bool = { false }
    ) async throws {
        // 流 1 与 3 的前置消息：与源项目保持一致，不改顺序。
        try await channel.send(try encodeXpcMessage(0x00000201, 1), stream: 1)
        try await channel.send(try encodeXpcMessage(0x00400001, 1), stream: 3)

        let request = try buildRequest(serverRoot: serverRoot)
        log("提交 TestFlight -ServerRoot 启动请求")
        if cancelled() { throw RSDLaunchError.cancelled }
        try await channel.send(try encodeXpcMessage(0x00010101, 1, request), stream: 1)

        var buffer = Data()
        var messages = 0
        while true {
            if cancelled() { throw RSDLaunchError.cancelled }
            messages += 1
            if messages % 32 == 0 { await Task.yield() }
            if cancelled() { throw RSDLaunchError.cancelled }

            if !buffer.isEmpty, let decoded = try? decodeXpcMessage(buffer) {
                buffer.removeFirst(decoded.consumed)
                guard case .dictionary(let pairs) = decoded.message.body ?? .null else { continue }
                func field(_ name: String) -> XpcValue? { pairs.first { $0.key == name }?.value }
                if let error = field("CoreDevice.error") {
                    throw RSDLaunchError.deviceError(describe(error))
                }
                if field("CoreDevice.output") != nil { return }
                continue
            }

            let chunk = try await channel.readData(max: 16384)
            if chunk.isEmpty { throw RSDLaunchError.connectionClosed }
            if buffer.count + chunk.count > 1_048_576 { throw RSDLaunchError.responseTooLarge }
            buffer.append(chunk)
        }
    }

    private static func describe(_ value: XpcValue) -> String {
        switch value {
        case .string(let text): return text
        case .dictionary(let pairs):
            return pairs.map { "\($0.key)=\(describe($0.value))" }.joined(separator: ", ")
        case .array(let items): return items.map(describe).joined(separator: ", ")
        case .int64(let number): return "\(number)"
        case .uint64(let number): return "\(number)"
        case .bool(let flag): return flag ? "true" : "false"
        case .data(let data): return "<\(data.count) bytes>"
        case .null: return "null"
        case .double(let number): return "\(number)"
        case .uuid(let value): return Bytes.hex(value.bytes)
        case .fileTransfer(let transfer): return "\(transfer)"
        }
    }
}

enum RSDLaunchError: LocalizedError, Equatable {
    case cancelled
    case connectionClosed
    case responseTooLarge
    case deviceError(String)

    var errorDescription: String? {
        switch self {
        case .cancelled: return "操作已取消"
        case .connectionClosed: return "启动通道提前关闭"
        case .responseTooLarge: return "启动响应超过 1 MiB"
        case .deviceError(let message): return "设备拒绝启动：\(message)"
        }
    }
}