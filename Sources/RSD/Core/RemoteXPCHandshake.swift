import Foundation

/// RSD 隧道内的 RemoteXPC 握手与服务发现。
///
/// ## 为什么不是 HTTP/2 请求
///
/// 此前用「HTTP/2 前导 + 空 SETTINGS + HEADERS(:method GET /:path /)」做服务发现，
/// 设备接受 TLS 握手后完全不回应——真机实测 10 秒超时。
///
/// 参考实现 `pymobiledevice3/remote/remotexpc.py` 的 `_do_handshake`：
///
/// > a RemoteXPC handshake against the RSD port yields `peer_info` describing every
/// > available service and the TCP port it listens on
///
/// 服务表来自 **RemoteXPC 握手**，不是 HTTP 请求。
///
/// ## 帧序列（顺序有严格要求）
///
/// ```
/// HTTP2_MAGIC
/// SettingsFrame(MAX_CONCURRENT_STREAMS=100, INITIAL_WINDOW_SIZE=16MiB)
/// WindowUpdateFrame(stream_id=0, increment=16MiB-65535)
/// HeadersFrame(stream_id=1, END_HEADERS)          ← ROOT_CHANNEL
/// HeadersFrame(stream_id=1) + DataFrame(#1)       ← send_request({})
/// HeadersFrame(stream_id=3, END_HEADERS)          ← REPLY_CHANNEL，必须在 term 之前
/// DataFrame(stream_id=1, XpcWrapper(flags=0x0201))
/// DataFrame(stream_id=3, XpcWrapper(ALWAYS_SET | INIT_HANDSHAKE))
/// ── 等对端 SettingsFrame ──
/// SettingsFrame(ACK)
/// ```
///
/// 参考实现的注释说明了顺序为什么重要：
///
/// > The receiving daemon validates frame ordering at the RemoteServiceDiscovery layer and
/// > rejects with "Invalid or missing remote device connection version flags" +
/// > xpc_connection_cancel() if Headers#3 isn't seen before Data#1's term.
///
/// ## 常量来源
///
/// 全部取自 `pymobiledevice3/remote/remotexpc.py` 与 `xpc_message.py`：
/// `ROOT_CHANNEL = 1`、`REPLY_CHANNEL = 3`、
/// `DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS = 100`、
/// `DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE = 16 * 1024 * 1024`。
enum RemoteXPCHandshake {

    // MARK: - 常量

    static let http2Magic = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    static let rootChannel: UInt32 = 1
    static let replyChannel: UInt32 = 3
    static let settingsMaxConcurrentStreams: UInt32 = 100
    static let settingsInitialWindowSize: UInt32 = 16 * 1024 * 1024
    static var windowIncrement: UInt32 { settingsInitialWindowSize - 65_535 }

    /// `MessagingProtocolVersion`（参考实现常量）。
    static let messagingProtocolVersion: UInt64 = 7
    /// `RemoteXPCVersionFlags`（参考实现常量，声明自己是非 legacy 的现代对端）。
    static let remoteXPCVersionFlags: UInt64 = 0x0100_0000_0000_0006

    /// XpcFlags（`xpc_message.py`）。
    enum XpcFlags {
        static let alwaysSet: UInt32 = 0x0000_0001
        static let ping: UInt32 = 0x0000_0002
        static let dataPresent: UInt32 = 0x0000_0100
        static let wantingReply: UInt32 = 0x0001_0000
        static let reply: UInt32 = 0x0002_0000
        static let initHandshake: UInt32 = 0x0040_0000
    }

    /// 握手里的 term 帧标志（参考实现写死 0x0201）。
    static let termFlags: UInt32 = 0x0201

    enum Error: LocalizedError {
        case streamClosed(String)
        case unexpectedFrame(type: UInt8, phase: String)
        case goAway(String)
        case rstStream(String)
        case malformed(String)
        case noPeerInfo
        case allVariantsFailed(String)

        var errorDescription: String? {
            switch self {
            case .streamClosed(let phase):
                return "RemoteXPC 握手在\(phase)期间被对端关闭"
            case .unexpectedFrame(let type, let phase):
                return "RemoteXPC 在\(phase)收到意外帧类型 \(type)"
            case .goAway(let detail):
                return "设备发出 GOAWAY：\(detail)"
            case .rstStream(let detail):
                return "设备重置了流：\(detail)"
            case .malformed(let detail):
                return "RemoteXPC 报文不合法：\(detail)"
            case .noPeerInfo:
                return "RemoteXPC 握手完成但没有拿到 peer_info"
            case .allVariantsFailed(let detail):
                return "8 种握手组合都没拿到服务表：\(detail)"
            }
        }
    }

    // MARK: - 帧构造

    /// HTTP/2 帧头：length(3) || type(1) || flags(1) || stream_id(4)。
    static func frame(type: UInt8, flags: UInt8, streamID: UInt32, payload: Data) -> Data {
        var out = Data()
        let length = payload.count
        out.append(UInt8(truncatingIfNeeded: length >> 16))
        out.append(UInt8(truncatingIfNeeded: length >> 8))
        out.append(UInt8(truncatingIfNeeded: length))
        out.append(type)
        out.append(flags)
        // stream_id 最高位是保留位，必须为 0。
        let sid = streamID & 0x7FFF_FFFF
        out.append(UInt8(truncatingIfNeeded: sid >> 24))
        out.append(UInt8(truncatingIfNeeded: sid >> 16))
        out.append(UInt8(truncatingIfNeeded: sid >> 8))
        out.append(UInt8(truncatingIfNeeded: sid))
        out.append(payload)
        return out
    }

    /// SETTINGS 帧：每个条目 `id(2) || value(4)`。
    static func settingsFrame(entries: [(UInt16, UInt32)], ack: Bool = false) -> Data {
        var payload = Data()
        for (id, value) in entries {
            payload.append(UInt8(truncatingIfNeeded: id >> 8))
            payload.append(UInt8(truncatingIfNeeded: id))
            payload.append(UInt8(truncatingIfNeeded: value >> 24))
            payload.append(UInt8(truncatingIfNeeded: value >> 16))
            payload.append(UInt8(truncatingIfNeeded: value >> 8))
            payload.append(UInt8(truncatingIfNeeded: value))
        }
        return frame(type: 0x04, flags: ack ? 0x01 : 0x00, streamID: 0, payload: payload)
    }

    static func windowUpdateFrame(streamID: UInt32, increment: UInt32) -> Data {
        var payload = Data()
        payload.append(UInt8(truncatingIfNeeded: increment >> 24))
        payload.append(UInt8(truncatingIfNeeded: increment >> 16))
        payload.append(UInt8(truncatingIfNeeded: increment >> 8))
        payload.append(UInt8(truncatingIfNeeded: increment))
        return frame(type: 0x08, flags: 0, streamID: streamID, payload: payload)
    }

    /// HEADERS 帧：空 HPACK 块，只带 END_HEADERS。
    static func headersFrame(streamID: UInt32, endHeaders: Bool = true) -> Data {
        frame(type: 0x01, flags: endHeaders ? 0x04 : 0x00, streamID: streamID, payload: Data())
    }

    static func dataFrame(streamID: UInt32, payload: Data, endStream: Bool = false) -> Data {
        frame(type: 0x00, flags: endStream ? 0x01 : 0x00, streamID: streamID, payload: payload)
    }

    /// XPC 消息外壳（24 字节头 + 可选对象体）。
    static func xpcWrapper(flags: UInt32, messageID: UInt64 = 0, body: XpcValue? = nil) throws -> Data {
        try encodeXpcMessage(flags, messageID, body)
    }

    // MARK: - 握手

    /// 握手期发出的字节摘要（诊断用）。
    private static var sentTrace = Data()
    /// 握手期收到的字节摘要（诊断用）。
    private static var receivedTrace = Data()

    /// 诊断摘要：让真机回传时能看出设备到底收到了什么、回了什么。
    static var traceSummary: String {
        func hex(_ data: Data, _ limit: Int) -> String {
            guard !data.isEmpty else { return "无" }
            let head = data.prefix(limit).map { String(format: "%02x", $0) }.joined()
            return "\(data.count) 字节：\(head)\(data.count > limit ? "…" : "")"
        }
        return "发出 \(hex(sentTrace, 128))；收到 \(hex(receivedTrace, 512))"
    }

    /// 本机握手 UUID。
    ///
    /// 设备用它在重连时判断是否同一个对端：UUID 变了会触发 re-attach，
    /// 关掉它之前公布的所有服务监听（参考实现 `default_handshake_uuid` 的注释）。
    /// 这里用固定的随机值，App 生命周期内保持不变。
    private static let stableUUID: Data = {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, 16, &bytes)
        // RFC 4122 v4：版本位与变体位。
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return Data(bytes)
    }()

    static func handshakeUUID() -> Data { stableUUID }

    static func recordSent(_ data: Data) {
        sentTrace.append(data)
    }

    static func resetTrace() {
        sentTrace = Data()
        receivedTrace = Data()
    }

    // MARK: - 握手变体

    /// 设备握手的可调维度。
    ///
    /// 真机反复只回空字典 ack（条目数=0），多轮单点修改都未命中。
    /// 与其一版一版试，不如一次把组合跑完，屏幕上直接列出每个变体的结果。
    struct Variant {
        let name: String
        /// 带内容的握手用奇数 id；空握手消息才用 0。
        let messageID: UInt64
        /// 是否带完整身份（`send_device_handshake`）；false 时发空字典。
        let withIdentity: Bool
        /// 是否额外带 `WANTING_REPLY` 标志。
        let wantingReply: Bool
        /// `RemoteXPCVersionFlags`；nil 表示不带 Properties。
        let versionFlags: UInt64?
        /// `MessagingProtocolVersion`。
        let protocolVersion: UInt64
        /// 是否在握手后再发一次 `send_request({})` 触发回复。
        let followUpEmptyRequest: Bool
    }

    /// 待试组合：覆盖 message_id 奇偶、身份有无、reply 标志、版本号。
    static let variants: [Variant] = [
        Variant(name: "id1+身份+flags6+v7", messageID: 1, withIdentity: true, wantingReply: false,
                versionFlags: 0x0100_0000_0000_0006, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+身份+flags6+v7+要回复", messageID: 1, withIdentity: true, wantingReply: true,
                versionFlags: 0x0100_0000_0000_0006, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+身份+flags0+v7", messageID: 1, withIdentity: true, wantingReply: false,
                versionFlags: 0, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+身份+无Properties+v7", messageID: 1, withIdentity: true, wantingReply: false,
                versionFlags: nil, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+身份+flags6+v6", messageID: 1, withIdentity: true, wantingReply: false,
                versionFlags: 0x0100_0000_0000_0006, protocolVersion: 6, followUpEmptyRequest: false),
        Variant(name: "id3+身份+flags6+v7", messageID: 3, withIdentity: true, wantingReply: false,
                versionFlags: 0x0100_0000_0000_0006, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+空字典+要回复", messageID: 1, withIdentity: false, wantingReply: true,
                versionFlags: nil, protocolVersion: 7, followUpEmptyRequest: false),
        Variant(name: "id1+身份+flags6+v7+追加空请求", messageID: 1, withIdentity: true, wantingReply: false,
                versionFlags: 0x0100_0000_0000_0006, protocolVersion: 7, followUpEmptyRequest: true)
    ]

    /// 单个变体的尝试结果（自检卡片逐条显示）。
    struct Attempt {
        let name: String
        let outcome: String
        let succeeded: Bool
    }

    /// 逐个尝试所有变体，返回第一个成功的 peer_info 与全部尝试记录。
    ///
    /// ## 为什么必须在**同一条**连接上试
    ///
    /// 真机实测（8 变体、独立连接）：
    /// ```
    /// 变体1 id1+身份+flags6+v7        → 超时
    /// 变体2 id1+身份+flags6+v7+要回复  → 读到 26 字节记录头后关闭  ← 有反应
    /// 变体3-8                         → 连接已被对端关闭
    /// ```
    ///
    /// 设备**只接受一条 TCP 连接**——后续建连全部被拒。
    /// 所以变体必须在同一条连接上依次发送，只有一个变体能拿到结果；
    /// 多连接方案从根上不成立。
    static func performTryingVariants(
        on stream: ByteStream,
        timeout: TimeInterval = 4,
        onAttempt: @Sendable (Attempt) -> Void = { _ in }
    ) async throws -> (peerInfo: [String: Any], attempts: [Attempt]) {
        var attempts: [Attempt] = []
        var lastError: (any Swift.Error)?

        for variant in variants {
            do {
                // perform 的 timeout 参数只在签名里，函数体从未使用——
                // readPeerInfo 的 512 次帧循环可以无限挂住。必须在这里套期限。
                let info = try await ReliableTimeout.run(
                    seconds: timeout,
                    onTimeout: { await stream.close() }
                ) {
                    try await perform(on: stream, timeout: timeout, variant: variant)
                }
                if info["Services"] != nil || !info.isEmpty {
                    let attempt = Attempt(
                        name: variant.name,
                        outcome: "成功，\(info.count) 个条目，Services=\(info["Services"] != nil ? "有" : "无")",
                        succeeded: true
                    )
                    attempts.append(attempt)
                    onAttempt(attempt)
                    return (info, attempts)
                }
                let attempt = Attempt(
                    name: variant.name,
                    outcome: "回空字典（\(info.count) 个条目）",
                    succeeded: false
                )
                attempts.append(attempt)
                onAttempt(attempt)
            } catch {
                lastError = error
                let attempt = Attempt(
                    name: variant.name,
                    outcome: error.localizedDescription.prefix(90).description,
                    succeeded: false
                )
                attempts.append(attempt)
                onAttempt(attempt)
            }
        }
        throw Error.allVariantsFailed(
            attempts.map { "\($0.name)：\($0.outcome)" }.joined(separator: "；")
                + (lastError.map { "；最后错误：\($0.localizedDescription)" } ?? "")
        )
    }

    /// 执行握手并返回 peer_info。
    ///
    /// - Parameters:
    ///   - stream: 已完成 TLS 握手的隧道流。
    ///   - timeout: 单帧等待期限（秒）。
    @discardableResult
    static func perform(
        on stream: ByteStream,
        timeout: TimeInterval = 10,
        variant: Variant = variants[0]
    ) async throws -> [String: Any] {
        resetTrace()
        let recording = RecordingStream(stream)
        let stream = recording
        let reader = BufferedReader(stream)

        // 1. 前导 + SETTINGS + WINDOW_UPDATE + Headers#1（**只发一次**）
        //
        // 参考实现的帧序列：
        //   HeadersFrame(ROOT_CHANNEL, END_HEADERS)
        //   send_request({})            ← 只发 DATA 帧
        //   HeadersFrame(REPLY_CHANNEL, END_HEADERS)
        //
        // 此前多发了一个空的 HeadersFrame(ROOT_CHANNEL)，设备状态机错位、
        // 一个字节都不回（真机实测：发出 204 字节，收到 0 字节）。
        try await writeAll(stream, http2Magic)
        try await writeAll(stream, settingsFrame(entries: [
            (0x0003, settingsMaxConcurrentStreams),  // MAX_CONCURRENT_STREAMS
            (0x0004, settingsInitialWindowSize)      // INITIAL_WINDOW_SIZE
        ]))
        try await writeAll(stream, windowUpdateFrame(streamID: 0, increment: windowIncrement))
        try await writeAll(stream, headersFrame(streamID: rootChannel))

        // 2. send_device_handshake()：只有 Data#1
        //
        // 参考实现 remotexpc.py 的 send_device_handshake：
        //   {"MessageType": "Handshake",
        //    "MessagingProtocolVersion": 7,
        //    "UUID": <host id>,
        //    "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
        //                   "SensitivePropertiesVisible": true},
        //    "Services": {}}
        //
        // 此前发的是空字典 {}——设备在没有身份的情况下回默认响应，拿不到服务表。
        // 真机实测：收到 180 字节、含多个 XPC 外壳，但解析出的 peer_info 是空字典。
        let handshakeBody: XpcValue
        if variant.withIdentity {
            var properties: [(key: String, value: XpcValue)] = []
            if let flags = variant.versionFlags {
                properties.append((key: "RemoteXPCVersionFlags", value: .uint64(XpcUInt64(flags))))
            }
            properties.append((key: "SensitivePropertiesVisible", value: .bool(true)))
            handshakeBody = .dictionary([
                (key: "MessageType", value: .string("Handshake")),
                (key: "MessagingProtocolVersion", value: .uint64(XpcUInt64(variant.protocolVersion))),
                (key: "UUID", value: .uuid(XpcUuid(handshakeUUID()))),
                (key: "Properties", value: .dictionary(properties)),
                (key: "Services", value: .dictionary([]))
            ])
        } else {
            handshakeBody = .dictionary([])
        }
        // message_id 必须是**奇数**。
        //
        // 参考实现 send_request 的注释：
        //   RemoteXPC numbers each side's messages with its own parity, stepping by two:
        //   the initiator's are odd, the listener's even. A listener asked to reply to an
        //   even id aborts ("Attempted to send non-reply msg on the reply channel"),
        //   taking the daemon down. **Only the empty handshake message is 0.**
        //
        // 真机实测：用 message_id=0 发带内容的握手，设备只回了一个空字典 ack
        // （条目数=0）就不再回应——正是这个症状。
        var wrapperFlags = XpcFlags.alwaysSet | XpcFlags.dataPresent
        if variant.wantingReply { wrapperFlags |= XpcFlags.wantingReply }
        let initWrapper = try xpcWrapper(
            flags: wrapperFlags,
            messageID: variant.messageID,
            body: handshakeBody
        )
        try await writeAll(stream, dataFrame(streamID: rootChannel, payload: initWrapper))

        // 可选：追加一次空请求触发设备回复。
        if variant.followUpEmptyRequest {
            let followUp = try xpcWrapper(
                flags: XpcFlags.alwaysSet | XpcFlags.dataPresent | XpcFlags.wantingReply,
                messageID: variant.messageID + 2,
                body: .dictionary([])
            )
            try await writeAll(stream, dataFrame(streamID: rootChannel, payload: followUp))
        }

        // 3. Headers#3 必须在 Data#1 的 term 之前——设备按顺序校验。
        try await writeAll(stream, headersFrame(streamID: replyChannel))

        // 4. Data#1(term) + Data#3(INIT_HANDSHAKE)
        try await writeAll(stream, dataFrame(
            streamID: rootChannel,
            payload: try xpcWrapper(flags: termFlags)
        ))
        try await writeAll(stream, dataFrame(
            streamID: replyChannel,
            payload: try xpcWrapper(flags: XpcFlags.alwaysSet | XpcFlags.initHandshake)
        ))

        // 5. 等对端 SETTINGS，其间可能先到 WINDOW_UPDATE。
        while true {
            let frame = try await readFrame(reader: reader)
            switch frame.type {
            case 0x04:  // SETTINGS
                if frame.flags & 0x01 == 0 {
                    try await writeAll(stream, settingsFrame(entries: [], ack: true))
                }
                // 握手阶段完成，继续读 peer_info。
                return try await readPeerInfo(reader: reader, stream: stream)
            case 0x08, 0x00, 0x01:  // WINDOW_UPDATE / DATA / HEADERS：记录后继续等
                continue
            case 0x07:  // GOAWAY
                throw Error.goAway(frame.payload.isEmpty ? "无详情" : String(decoding: frame.payload, as: UTF8.self))
            case 0x03:  // RST_STREAM
                throw Error.rstStream("握手期间")
            default:
                continue
            }
        }
    }

    /// 读 peer_info：对端在 REPLY_CHANNEL 上回 XPC 字典。
    /// 读 peer_info。
    ///
    /// 真机实测：第一条 DATA 帧的 XPC 字典声明 `count=4` 但 entry 内容还没到——
    /// peer_info 跨多条 DATA 帧。必须在 **END_STREAM** 之后才解析，
    /// 否则拿到的是半截字典（实测解析出空字典，报「没有 Services 键」）。
    private static func readPeerInfo(reader: BufferedReader, stream: ByteStream) async throws -> [String: Any] {
        // 参考实现 `receive_response` 的三条规则：
        //   1. 任何 DATA 帧都收——不按 stream_id 过滤
        //   2. 外壳解析遇到 TruncatedDataError 时把数据攒进 _previous_frame_data 继续收
        //   3. 空字典（payload.data 为空）跳过，继续等下一条
        //
        // 真机实测：stream 1 上的 XPC 字典声明 4 个条目但内容全空
        // （00f00000 04000000 00000000），真正的 peer_info 在 msgid=2 / msgid=4 的帧里。
        // 旧实现只累积 stream 1 且不跨帧拼接，拿到的是空字典。
        var pending = Data()

        for _ in 0 ..< 512 {
            let frame = try await readFrame(reader: reader)
            switch frame.type {
            case 0x00:  // DATA
                pending.append(frame.payload)
                // 外壳不完整就继续攒（对应参考实现的 TruncatedDataError 分支）。
                guard pending.count >= XPC.messageHeaderLength else { continue }
                let declared = Int((try? Bytes.readU64LE(pending, 8)) ?? 0)
                guard XPC.messageHeaderLength + declared <= pending.count else { continue }

                // 完整外壳：解析。
                guard let info = try? decodePeerInfo(pending) else {
                    // 这条不是字典或魔数不符：丢掉重新攒。
                    pending = Data()
                    continue
                }
                // 空字典不带信息，跳过继续等（参考实现 `if not payload.data: continue`）。
                if info.isEmpty {
                    pending = Data()
                    continue
                }
                if let nested = info["peer_info"] as? [String: Any], !nested.isEmpty {
                    return nested
                }
                return info
            case 0x04:  // SETTINGS
                if frame.flags & 0x01 == 0 {
                    try await writeAll(stream, settingsFrame(entries: [], ack: true))
                }
            case 0x07:
                throw Error.goAway(String(decoding: frame.payload, as: UTF8.self))
            case 0x03:
                throw Error.rstStream("读取 peer_info 期间")
            default:
                continue
            }
        }
        throw Error.noPeerInfo
    }

    /// 从累积的 DATA 里解出 peer_info。
    ///
    /// 外壳是 24 字节 XPC 头；对象体是 OPACK 字典（peer_info 用的不是 XPC 对象树，
    /// 而是 `peer_info` 键下的字典）。
    static func decodePeerInfo(_ data: Data) throws -> [String: Any] {
        guard data.count >= XPC.messageHeaderLength else {
            throw Error.malformed("数据只有 \(data.count) 字节，不足 24 字节外壳")
        }
        let magic = try Bytes.readU32LE(data, 0)
        guard magic == XPC.messageMagic else {
            throw Error.malformed("外壳魔数 0x\(String(format: "%08x", magic)) 不是 XPC 消息")
        }
        let bodyLength = Int(try Bytes.readU64LE(data, 8))
        guard bodyLength >= 0, XPC.messageHeaderLength + bodyLength <= data.count else {
            throw Error.malformed("外壳声明 body \(bodyLength) 字节，实际只有 \(data.count - XPC.messageHeaderLength)")
        }
        let body = data.subdata(in: data.startIndex + XPC.messageHeaderLength ..< data.startIndex + XPC.messageHeaderLength + bodyLength)
        guard !body.isEmpty else { throw Error.malformed("外壳没有 body") }

        // 对象体：magic(4) + version(4) + 对象树，由 decodeXpcObject 整体解析。
        let value = try decodeXpcObject(body)
        guard let dict = xpcDictionary(value) else {
            throw Error.malformed("peer_info 不是字典")
        }
        return dict
    }

    /// 把 XpcValue 字典转成 `[String: Any]`。
    private static func xpcDictionary(_ value: XpcValue) -> [String: Any]? {
        guard case .dictionary(let entries) = value else { return nil }
        var out: [String: Any] = [:]
        for (key, item) in entries {
            out[key] = xpcAny(item)
        }
        return out
    }

    private static func xpcAny(_ value: XpcValue) -> Any {
        switch value {
        case .dictionary(let entries):
            var out: [String: Any] = [:]
            for (key, item) in entries { out[key] = xpcAny(item) }
            return out
        case .array(let items):
            return items.map { xpcAny($0) }
        case .string(let text):
            return text
        case .int64(let number):
            return number
        case .uint64(let number):
            return number.value
        case .double(let number):
            return number.value
        case .bool(let flag):
            return flag
        case .data(let blob):
            return blob
        case .uuid(let blob):
            return blob.bytes
        case .fileTransfer(let transfer):
            return transfer
        case .null:
            return NSNull()
        }
    }

    // MARK: - 帧读取

    struct Frame {
        let type: UInt8
        let flags: UInt8
        let streamID: UInt32
        let payload: Data
    }

    static func readFrame(reader: BufferedReader) async throws -> Frame {
        let header = try await reader.readExact(9)
        let base = header.startIndex
        let length = (Int(header[base]) << 16) | (Int(header[base + 1]) << 8) | Int(header[base + 2])
        let type = header[base + 3]
        let flags = header[base + 4]
        let streamID = (UInt32(header[base + 5]) << 24)
            | (UInt32(header[base + 6]) << 16)
            | (UInt32(header[base + 7]) << 8)
            | UInt32(header[base + 8])
        guard length <= 1_048_576 else {
            throw Error.malformed("帧长度 \(length) 超过 1 MiB")
        }
        let payload = length == 0 ? Data() : try await reader.readExact(length)
        receivedTrace.append(header)
        receivedTrace.append(payload)
        return Frame(type: type, flags: flags, streamID: streamID, payload: payload)
    }
}

/// 记录发出的字节，用于诊断。
private final class RecordingStream: ByteStream, @unchecked Sendable {
    private let base: ByteStream
    init(_ base: ByteStream) { self.base = base }

    func read(max: Int) async throws -> Data? { try await base.read(max: max) }

    func write(_ data: Data) async throws {
        RemoteXPCHandshake.recordSent(data)
        try await base.write(data)
    }

    func close() async { await base.close() }
}
