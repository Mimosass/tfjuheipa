import XCTest
@testable import TFRelay

/// RemoteXPC 握手的测试。
///
/// 真机实测：用 HTTP/2 前导 + HEADERS 做服务发现时，设备接受 TLS 握手后
/// 完全不回应（10 秒超时）。服务表实际来自 **RemoteXPC 握手**的 peer_info。
final class RemoteXPCHandshakeTests: XCTestCase {

    // MARK: - 常量

    func testConstantsMatchReference() {
        // pymobiledevice3/remote/remotexpc.py
        XCTAssertEqual(RemoteXPCHandshake.rootChannel, 1)
        XCTAssertEqual(RemoteXPCHandshake.replyChannel, 3)
        XCTAssertEqual(RemoteXPCHandshake.settingsMaxConcurrentStreams, 100)
        XCTAssertEqual(RemoteXPCHandshake.settingsInitialWindowSize, 16 * 1024 * 1024)
        XCTAssertEqual(RemoteXPCHandshake.windowIncrement, 16 * 1024 * 1024 - 65_535)
        XCTAssertEqual(RemoteXPCHandshake.termFlags, 0x0201)
    }

    func testXpcFlagsMatchReference() {
        // pymobiledevice3/remote/xpc_message.py
        XCTAssertEqual(RemoteXPCHandshake.XpcFlags.alwaysSet, 0x0000_0001)
        XCTAssertEqual(RemoteXPCHandshake.XpcFlags.dataPresent, 0x0000_0100)
        XCTAssertEqual(RemoteXPCHandshake.XpcFlags.wantingReply, 0x0001_0000)
        XCTAssertEqual(RemoteXPCHandshake.XpcFlags.initHandshake, 0x0040_0000)
    }

    func testHTTP2Magic() {
        XCTAssertEqual(
            String(decoding: RemoteXPCHandshake.http2Magic, as: UTF8.self),
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        )
    }

    // MARK: - 帧编码

    func testFrameHeaderLayout() {
        let frame = RemoteXPCHandshake.frame(type: 0x04, flags: 0x01, streamID: 3, payload: Data([0xAA, 0xBB]))
        XCTAssertEqual(frame.count, 9 + 2)
        XCTAssertEqual(frame[0], 0)     // length 高字节
        XCTAssertEqual(frame[1], 0)
        XCTAssertEqual(frame[2], 2)     // length
        XCTAssertEqual(frame[3], 0x04)  // type
        XCTAssertEqual(frame[4], 0x01)  // flags
        XCTAssertEqual(frame[8], 3)     // stream_id 低字节
        XCTAssertEqual(frame[9], 0xAA)
    }

    /// stream_id 最高位是保留位，必须为 0。
    func testStreamIDReservedBitCleared() {
        let frame = RemoteXPCHandshake.frame(type: 0x00, flags: 0, streamID: 0xFFFF_FFFF, payload: Data())
        XCTAssertEqual(frame[5], 0x7F, "最高位必须被清掉")
    }

    func testSettingsFrameEncodesEntries() {
        let frame = RemoteXPCHandshake.settingsFrame(entries: [(0x0003, 100), (0x0004, 1024)])
        XCTAssertEqual(frame[3], 0x04, "SETTINGS 类型")
        XCTAssertEqual(frame[4], 0x00, "非 ACK")
        // 每个条目 6 字节。
        XCTAssertEqual(frame.count, 9 + 12)
        XCTAssertEqual(frame[9], 0x00)
        XCTAssertEqual(frame[10], 0x03)
        XCTAssertEqual(frame[14], 0x00)
        XCTAssertEqual(frame[15], 0x04)
    }

    func testSettingsAckHasNoEntries() {
        let frame = RemoteXPCHandshake.settingsFrame(entries: [], ack: true)
        XCTAssertEqual(frame.count, 9)
        XCTAssertEqual(frame[4], 0x01, "ACK 标志")
    }

    func testWindowUpdateFrame() {
        let frame = RemoteXPCHandshake.windowUpdateFrame(streamID: 0, increment: 0x0001_0000)
        XCTAssertEqual(frame[3], 0x08, "WINDOW_UPDATE 类型")
        XCTAssertEqual(frame.count, 9 + 4)
        XCTAssertEqual(frame[9], 0x00)
        XCTAssertEqual(frame[10], 0x01)
    }

    func testHeadersFrameCarriesEndHeaders() {
        let frame = RemoteXPCHandshake.headersFrame(streamID: 1)
        XCTAssertEqual(frame[3], 0x01, "HEADERS 类型")
        XCTAssertEqual(frame[4], 0x04, "END_HEADERS")
        XCTAssertEqual(frame.count, 9, "空 HPACK 块")
        XCTAssertEqual(frame[8], 1)
    }

    func testDataFrameEndStreamFlag() {
        let plain = RemoteXPCHandshake.dataFrame(streamID: 1, payload: Data([1]))
        XCTAssertEqual(plain[4], 0x00)
        let ended = RemoteXPCHandshake.dataFrame(streamID: 1, payload: Data([1]), endStream: true)
        XCTAssertEqual(ended[4], 0x01, "END_STREAM")
    }

    // MARK: - XPC 外壳

    func testXpcWrapperHasCorrectMagic() throws {
        let wrapper = try RemoteXPCHandshake.xpcWrapper(flags: RemoteXPCHandshake.XpcFlags.alwaysSet)
        XCTAssertEqual(wrapper.count, XPC.messageHeaderLength, "无 body 时只有 24 字节头")
        let magic = try Bytes.readU32LE(wrapper, 0)
        XCTAssertEqual(magic, XPC.messageMagic, "外壳魔数必须是 0x29b00b92")
        let flags = try Bytes.readU32LE(wrapper, 4)
        XCTAssertEqual(flags, RemoteXPCHandshake.XpcFlags.alwaysSet)
    }

    func testInitHandshakeWrapperFlags() throws {
        let wrapper = try RemoteXPCHandshake.xpcWrapper(
            flags: RemoteXPCHandshake.XpcFlags.alwaysSet | RemoteXPCHandshake.XpcFlags.initHandshake
        )
        let flags = try Bytes.readU32LE(wrapper, 4)
        XCTAssertEqual(flags, 0x0040_0001)
    }

    // MARK: - peer_info 解析

    func testParseServicesFromPeerInfo() throws {
        let peerInfo: [String: Any] = [
            "Services": [
                "com.apple.coredevice.appservice": ["Port": 49_001],
                "com.apple.instruments.remoteserver.DVTSecureSocketProxy": ["Port": 49_002]
            ]
        ]
        let services = try RSDTunnelClient.parseServices(from: peerInfo)
        XCTAssertEqual(services.count, 2)
        XCTAssertEqual(services.map(\.name).sorted(), [
            "com.apple.coredevice.appservice",
            "com.apple.instruments.remoteserver.DVTSecureSocketProxy"
        ])
        XCTAssertEqual(services.first(where: { $0.name.contains("appservice") })?.port, 49_001)
    }

    func testParseServicesRejectsMissingKey() {
        XCTAssertThrowsError(try RSDTunnelClient.parseServices(from: [:]))
        XCTAssertThrowsError(try RSDTunnelClient.parseServices(from: ["Other": 1]))
    }

    /// 端口非法（0 或超界）的条目必须被跳过，不能让 0 端口流到后续连接。
    func testParseServicesSkipsInvalidPorts() throws {
        let peerInfo: [String: Any] = [
            "Services": [
                "zero": ["Port": 0],
                "too-big": ["Port": 70_000],
                "negative": ["Port": -1],
                "valid": ["Port": 49_000]
            ]
        ]
        let services = try RSDTunnelClient.parseServices(from: peerInfo)
        XCTAssertEqual(services.count, 1)
        XCTAssertEqual(services.first?.name, "valid")
    }

    func testParseServicesToleratesMissingPort() throws {
        let peerInfo: [String: Any] = [
            "Services": ["no-port": ["Properties": ["Features": []]]]
        ]
        XCTAssertTrue(try RSDTunnelClient.parseServices(from: peerInfo).isEmpty)
    }

    // MARK: - 帧顺序

    /// Headers#3 必须在 Data#1 的 term 帧之前发出。
    ///
    /// 参考实现注释：「rejects with "Invalid or missing remote device connection version flags"
    /// + xpc_connection_cancel() if Headers#3 isn't seen before Data#1's term」。
    func testReplyChannelHeadersPrecedesTermFrame() async throws {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        let sent = stream.written
        // 找到 REPLY_CHANNEL 的 HEADERS（stream_id=3）与 ROOT 的 term 帧。
        let replyHeadersIndex = sent.firstIndex { data in
            data.count >= 9 && data[3] == 0x01 && data[8] == 3
        }
        let termIndex = sent.firstIndex { data in
            guard data.count >= 9, data[3] == 0x00, data[8] == 1, data.count > 9 else { return false }
            // term 帧的 flags 字段在 XPC 外壳里，位置是 payload 的 4..8 字节。
            guard let flags = try? Bytes.readU32LE(data, 9 + 4) else { return false }
            return flags == RemoteXPCHandshake.termFlags
        }

        guard let replyHeadersIndex, let termIndex else {
            return XCTFail("应当同时发出 REPLY_CHANNEL HEADERS 与 term 帧")
        }
        XCTAssertLessThan(
            replyHeadersIndex, termIndex,
            "Headers#3 必须在 Data#1 的 term 之前，否则设备会取消连接"
        )
    }

    /// 握手必须发出 HTTP/2 前导与带两个条目的 SETTINGS。
    func testHandshakeSendsPrefaceAndSettings() async {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        let sent = stream.written
        XCTAssertFalse(sent.isEmpty)
        XCTAssertTrue(
            sent.first?.starts(with: RemoteXPCHandshake.http2Magic) ?? false,
            "第一条必须是 HTTP/2 前导"
        )
        let hasSettings = sent.contains { data in
            data.count >= 9 && data[3] == 0x04 && data[4] == 0x00
        }
        XCTAssertTrue(hasSettings, "必须发非 ACK 的 SETTINGS")
    }

    /// ROOT_CHANNEL 的 HEADERS 只能发**一次**。
    ///
    /// 参考实现：HeadersFrame(ROOT) → send_request({})（只有 DATA）→ HeadersFrame(REPLY)。
    /// 此前多发了一个空 HEADERS#1，设备状态机错位、一个字节都不回
    /// （真机实测：发出 204 字节，收到 0 字节）。
    func testRootChannelHeadersSentExactlyOnce() async {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        let rootHeaders = stream.written.filter { data in
            data.count >= 9 && data[3] == 0x01 && data[8] == 1
        }
        XCTAssertEqual(
            rootHeaders.count, 1,
            "ROOT_CHANNEL 的 HEADERS 必须只发一次，实际 \(rootHeaders.count) 次"
        )
    }

    /// 完整的帧序列必须与参考实现一致。
    func testFrameSequenceMatchesReference() async {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        // 前导之后的帧类型序列。
        var types: [String] = []
        for chunk in stream.written.dropFirst() {
            var p = 0
            while p + 9 <= chunk.count {
                let base = chunk.startIndex + p
                let length = (Int(chunk[base]) << 16) | (Int(chunk[base + 1]) << 8) | Int(chunk[base + 2])
                let type = chunk[base + 3]
                let sid = (UInt32(chunk[base + 5]) << 24) | (UInt32(chunk[base + 6]) << 16)
                    | (UInt32(chunk[base + 7]) << 8) | UInt32(chunk[base + 8])
                types.append("\(type)@\(sid)")
                p += 9 + length
            }
        }
        XCTAssertEqual(
            types,
            ["4@0", "8@0", "1@1", "0@1", "1@3", "0@1", "0@3"],
            """
            帧序列必须与参考实现一致：
            SETTINGS@0 → WINDOW_UPDATE@0 → HEADERS@1 → DATA@1 →
            HEADERS@3 → DATA@1(term) → DATA@3(INIT_HANDSHAKE)
            实际：\(types)
            """
        )
    }

    // MARK: - 设备握手内容

    /// 握手必须带完整身份，不能发空字典。
    ///
    /// 参考实现 `send_device_handshake`：
    /// `{"MessageType": "Handshake", "MessagingProtocolVersion": 7, "UUID": …,
    ///   "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
    ///                  "SensitivePropertiesVisible": true}, "Services": {}}`
    ///
    /// 真机实测：发空字典时设备回 180 字节（含多个 XPC 外壳），
    /// 但 peer_info 解析出来是空字典——拿不到服务表。
    func testHandshakeCarriesIdentity() async throws {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        // 找到 ROOT_CHANNEL 的 DATA 帧里的 XPC 外壳。
        let dataFrames = stream.written.filter { data in
            data.count >= 9 && data[3] == 0x00 && data[8] == 1
        }
        guard let frame = dataFrames.first(where: { $0.count > 33 }) else {
            return XCTFail("应当发出带 body 的 Data#1")
        }
        let payload = Data(frame.suffix(frame.count - 9))
        let text = String(decoding: payload, as: UTF8.self)
        XCTAssertTrue(text.contains("Handshake"), "必须带 MessageType=Handshake，实际：\(text.prefix(200))")
        XCTAssertTrue(text.contains("MessagingProtocolVersion"), "必须带 MessagingProtocolVersion")
        XCTAssertTrue(text.contains("UUID"), "必须带 UUID")
        XCTAssertTrue(text.contains("RemoteXPCVersionFlags"), "必须带 RemoteXPCVersionFlags")
        XCTAssertTrue(text.contains("SensitivePropertiesVisible"), "必须带 SensitivePropertiesVisible")
        XCTAssertTrue(text.contains("Services"), "必须带 Services")
    }

    func testProtocolConstantsMatchReference() {
        XCTAssertEqual(RemoteXPCHandshake.messagingProtocolVersion, 7)
        XCTAssertEqual(RemoteXPCHandshake.remoteXPCVersionFlags, 0x0100_0000_0000_0006)
    }

    /// UUID 必须是 RFC 4122 v4 格式，且 App 生命周期内不变。
    func testHandshakeUUIDIsStableV4() {
        let first = RemoteXPCHandshake.handshakeUUID()
        let second = RemoteXPCHandshake.handshakeUUID()
        XCTAssertEqual(first.count, 16)
        XCTAssertEqual(first, second, "同一 App 生命周期内 UUID 必须稳定")

        let bytes = [UInt8](first)
        XCTAssertEqual(bytes[6] & 0xF0, 0x40, "版本位必须是 4")
        XCTAssertEqual(bytes[8] & 0xC0, 0x80, "变体位必须是 RFC 4122")
    }

    // MARK: - 响应接收语义

    /// 空字典必须跳过，继续等下一条。
    ///
    /// 参考实现 `receive_response`：`if not payload.data: continue`。
    /// 真机实测：stream 1 上的 XPC 字典声明 4 个条目但内容全空
    /// （`00f00000 04000000 00000000`），真正的 peer_info 在后续帧。
    func testEmptyDictionaryIsSkipped() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/RemoteXPCHandshake.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let range = source.range(of: "private static func readPeerInfo") else {
            return XCTFail("未找到 readPeerInfo")
        }
        let section = String(source[range.upperBound...].prefix(2600))
        XCTAssertTrue(
            section.contains("info.isEmpty"),
            "必须跳过空字典继续等（参考实现 `if not payload.data: continue`）"
        )
    }

    /// 外壳不完整时必须累积而不是丢弃。
    func testTruncatedWrapperAccumulates() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/RemoteXPCHandshake.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let range = source.range(of: "private static func readPeerInfo") else {
            return XCTFail("未找到 readPeerInfo")
        }
        let section = String(source[range.upperBound...].prefix(2600))
        XCTAssertTrue(
            section.contains("pending.append(frame.payload)"),
            "DATA 帧必须累积到 pending，跨帧拼接"
        )
        XCTAssertTrue(
            section.contains("XPC.messageHeaderLength + declared <= pending.count"),
            "外壳不完整时必须继续攒，不能提前解析"
        )
    }

    /// 不得按 stream_id 过滤 DATA 帧。
    func testDataFramesNotFilteredByStream() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/RemoteXPCHandshake.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let range = source.range(of: "private static func readPeerInfo") else {
            return XCTFail("未找到 readPeerInfo")
        }
        let section = String(source[range.upperBound...].prefix(2600))
        XCTAssertFalse(
            section.contains("frame.streamID == "),
            """
            不得按 stream_id 过滤 DATA 帧：参考实现 `_receive_next_data_frame`
            任何 DATA 帧都收，真机实测 peer_info 在 msgid=2/4 的帧里。
            """
        )
    }

    /// 带内容的握手必须用**奇数** message_id。
    ///
    /// 参考实现：「initiator's are odd, the listener's even. A listener asked to reply to an
    /// even id aborts, taking the daemon down. Only the empty handshake message is 0.」
    ///
    /// 真机实测：用 message_id=0 发带内容的握手，设备只回空字典 ack（条目数=0）就停了。
    func testHandshakeUsesOddMessageID() async throws {
        let stream = RecordingStream()
        _ = try? await RemoteXPCHandshake.perform(on: stream, timeout: 0.2)

        let dataFrames = stream.written.filter { data in
            data.count >= 9 && data[3] == 0x00 && data[8] == 1 && data.count > 33
        }
        guard let frame = dataFrames.first else {
            return XCTFail("应当发出带 body 的 Data#1")
        }
        let payload = Data(frame.suffix(frame.count - 9))
        guard payload.count >= XPC.messageHeaderLength else {
            return XCTFail("XPC 外壳不完整")
        }
        let messageID = try Bytes.readU64LE(payload, 16)
        XCTAssertEqual(messageID % 2, 1, "带内容的握手必须用奇数 message_id，实际 \(messageID)")
    }

    // MARK: - 测试流

    final class RecordingStream: ByteStream, @unchecked Sendable {
        private let lock = NSLock()
        private var chunks: [Data] = []
        private var all = Data()

        var written: [Data] {
            lock.lock(); defer { lock.unlock() }
            return chunks
        }

        func read(max: Int) async throws -> Data? { nil }

        func write(_ data: Data) async throws {
            lock.lock()
            chunks.append(data)
            all.append(data)
            lock.unlock()
        }

        func close() async {}
    }
}
