import XCTest
@testable import TFRelay

/// RPPairing 帧格式与会话状态机的离线测试。
///
/// 不启动真实设备：用脚本化字节流模拟设备应答，覆盖
/// 帧编解码、握手响应解析、pair-verify 的失败路径与状态机约束。
final class RPPairingTests: XCTestCase {

    // MARK: - 帧编解码

    private func frame(_ value: [String: Any]) -> Data {
        let body = try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        return Data("RPPairing".utf8) + Bytes.u16be(UInt16(body.count)) + body
    }

    func testSendPlainWritesMagicLengthAndEnvelope() async throws {
        let stream = ScriptStream()
        let socket = RPPairingSocket(stream: stream)
        try await socket.sendPlain(["request": ["_0": ["handshake": ["_0": [:]]]]])

        let written = stream.written
        XCTAssertEqual(written.prefix(9), Data("RPPairing".utf8), "必须以 RPPairing 魔法开头")
        let length = try Bytes.readU16BE(written, 9)
        XCTAssertEqual(Int(length), written.count - 11, "长度字段是大端且只覆盖 JSON 正文")

        let json = try JSONSerialization.jsonObject(with: written.subdata(in: 11 ..< written.count)) as? [String: Any]
        XCTAssertEqual(json?["originatedBy"] as? String, "host")
        XCTAssertEqual(json?["sequenceNumber"] as? Int, 0)
        guard let message = json?["message"] as? [String: Any],
              let plain = message["plain"] as? [String: Any] else {
            return XCTFail("应当是 plain 信封")
        }
        XCTAssertNotNil(plain["_0"])
    }

    func testSequenceNumberIncrements() async throws {
        let stream = ScriptStream()
        let socket = RPPairingSocket(stream: stream)
        try await socket.sendPlain(["a": 1])
        try await socket.sendPlain(["b": 2])

        let first = stream.written
        let firstLength = Int(try Bytes.readU16BE(first, 9))
        let secondStart = 11 + firstLength
        let second = first.subdata(in: secondStart ..< first.count)
        let json = try JSONSerialization.jsonObject(with: second.subdata(in: 11 ..< second.count)) as? [String: Any]
        XCTAssertEqual(json?["sequenceNumber"] as? Int, 1)
    }

    func testSendEncryptedWrapsBase64() async throws {
        let stream = ScriptStream()
        let socket = RPPairingSocket(stream: stream)
        let ciphertext = Data([0x01, 0x02, 0x03])
        try await socket.sendEncrypted(ciphertext)

        let json = try JSONSerialization.jsonObject(with: stream.written.subdata(in: 11 ..< stream.written.count)) as? [String: Any]
        guard let message = json?["message"] as? [String: Any],
              let encrypted = message["streamEncrypted"] as? [String: Any],
              let encoded = encrypted["_0"] as? String else {
            return XCTFail("应当是 streamEncrypted 信封")
        }
        XCTAssertEqual(Data(base64Encoded: encoded), ciphertext)
    }

    func testSendFrameRejectsOversizeBody() async {
        let stream = ScriptStream()
        let socket = RPPairingSocket(stream: stream)
        let huge = String(repeating: "x", count: 70_000)
        do {
            try await socket.sendPlain(["padding": huge])
            XCTFail("超过 65535 字节的帧应当被拒绝")
        } catch let error as RPPairingError {
            guard case .frameTooLarge = error else {
                return XCTFail("应当是 frameTooLarge，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testReceiveUnwrapsPlainEnvelope() async throws {
        let stream = ScriptStream(frame(["message": ["plain": ["_0": ["hello": "world"]]]]))
        let socket = RPPairingSocket(stream: stream)
        let received = try await socket.receive()
        XCTAssertEqual(received["hello"] as? String, "world", "plain 信封应返回其 _0")
    }

    func testReceiveReturnsWholeMessageForEncryptedEnvelope() async throws {
        let stream = ScriptStream(frame(["message": ["streamEncrypted": ["_0": "AQID"]]]))
        let socket = RPPairingSocket(stream: stream)
        let received = try await socket.receive()
        guard let encrypted = received["streamEncrypted"] as? [String: Any] else {
            return XCTFail("加密信封应返回整个 message 字典")
        }
        XCTAssertEqual(encrypted["_0"] as? String, "AQID")
    }

    func testReceiveRejectsWrongMagic() async {
        let stream = ScriptStream(Data("NotPairing".utf8) + Data([0x00, 0x02, 0x7B, 0x7D]))
        let socket = RPPairingSocket(stream: stream)
        do {
            _ = try await socket.receive()
            XCTFail("错误帧头应当被拒绝")
        } catch let error as RPPairingError {
            guard case .unexpectedMagic = error else {
                return XCTFail("应当是 unexpectedMagic，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testReceiveRejectsInvalidEnvelope() async {
        // 魔法正确、长度正确，但正文不是含 message 的 JSON 对象。
        let body = Data("[1,2,3]".utf8)
        let stream = ScriptStream(Data("RPPairing".utf8) + Bytes.u16be(UInt16(body.count)) + body)
        let socket = RPPairingSocket(stream: stream)
        do {
            _ = try await socket.receive()
            XCTFail("非对象 JSON 应当被拒绝")
        } catch let error as RPPairingError {
            guard case .invalidEnvelope = error else {
                return XCTFail("应当是 invalidEnvelope，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testReceiveRejectsEnvelopeWithoutMessage() async {
        let body = Data(#"{"originatedBy":"host"}"#.utf8)
        let stream = ScriptStream(Data("RPPairing".utf8) + Bytes.u16be(UInt16(body.count)) + body)
        let socket = RPPairingSocket(stream: stream)
        do {
            _ = try await socket.receive()
            XCTFail("缺少 message 应当被拒绝")
        } catch let error as RPPairingError {
            guard case .invalidEnvelope = error else {
                return XCTFail("应当是 invalidEnvelope，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 握手响应解析

    private func handshakeReply(
        version: Int = 26,
        minimum: Int = 8,
        allowsTunnel: Bool = true,
        allowsPairSetup: Bool = true
    ) -> Data {
        frame([
            "message": ["plain": ["_0": [
                "response": ["_1": ["handshake": ["_0": [
                    "wireProtocolVersion": version,
                    "minimumSupportedWireProtocolVersion": minimum,
                    "deviceOptions": [
                        "allowsIncomingTunnelConnections": allowsTunnel,
                        "allowsPairSetup": allowsPairSetup
                    ]
                ]]]]
            ]]]
        ])
    }

    func testHandshakeParsesCapabilities() async throws {
        let stream = ScriptStream(handshakeReply())
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        let info = try await client.attemptPairVerify()

        XCTAssertEqual(info.wireProtocolVersion, 26)
        XCTAssertEqual(info.minimumWireProtocolVersion, 8)
        XCTAssertEqual(info.allowsIncomingTunnelConnections, true)
        XCTAssertEqual(info.allowsPairSetup, true)
    }

    func testHandshakeSendsAttemptPairVerifyAndVersion() async throws {
        let stream = ScriptStream(handshakeReply())
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        _ = try await client.attemptPairVerify()

        let json = try JSONSerialization.jsonObject(with: stream.written.subdata(in: 11 ..< stream.written.count)) as? [String: Any]
        guard let message = json?["message"] as? [String: Any],
              let plain = message["plain"] as? [String: Any],
              let request = plain["_0"] as? [String: Any],
              let outer = request["request"] as? [String: Any],
              let inner = outer["_0"] as? [String: Any],
              let handshake = inner["handshake"] as? [String: Any],
              let body = handshake["_0"] as? [String: Any],
              let options = body["hostOptions"] as? [String: Any] else {
            return XCTFail("握手请求结构不符")
        }
        XCTAssertEqual(options["attemptPairVerify"] as? Bool, true)
        XCTAssertEqual(body["wireProtocolVersion"] as? Int, 19)
    }

    /// 设备声明不接受隧道连接时必须立即失败，再往下走也没用。
    func testHandshakeRejectsTunnelDisabled() async {
        let stream = ScriptStream(handshakeReply(allowsTunnel: false))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            _ = try await client.attemptPairVerify()
            XCTFail("不接受隧道连接时应当失败")
        } catch let error as RPPairingError {
            guard case .tunnelsDisabled = error else {
                return XCTFail("应当是 tunnelsDisabled，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
        XCTAssertTrue(stream.didClose, "握手失败必须关闭连接")
    }

    func testHandshakeRejectsMissingResponse() async {
        let stream = ScriptStream(frame(["message": ["plain": ["_0": ["other": 1]]]]))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            _ = try await client.attemptPairVerify()
            XCTFail("缺少握手响应应当失败")
        } catch let error as RPPairingError {
            guard case .missingHandshake = error else {
                return XCTFail("应当是 missingHandshake，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 状态机约束

    func testPreSharedKeyRequiresVerifiedState() async {
        let stream = ScriptStream()
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            _ = try client.preSharedKey
            XCTFail("未验证时取 PSK 应当抛出")
        } catch let error as RPPairingError {
            guard case .invalidState = error else {
                return XCTFail("应当是 invalidState，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 握手失败后不得复用同一会话重试。
    func testHandshakeCannotBeRetriedAfterFailure() async {
        let stream = ScriptStream(frame(["message": ["plain": ["_0": ["other": 1]]]]))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        _ = try? await client.attemptPairVerify()
        // 第二次调用应当因状态已失败而拒绝，而不是重新握手。
        do {
            _ = try await client.attemptPairVerify()
            XCTFail("失败后重试应当被拒绝")
        } catch let error as RPPairingError {
            guard case .invalidState = error else {
                return XCTFail("应当是 invalidState，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testValidatePairingRejectsNonNewState() async {
        let stream = ScriptStream()
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        let record = sampleRecord()
        // 先让握手失败，使状态离开 new。
        let failing = RemotePairingClient(socket: RPPairingSocket(stream: ScriptStream(frame(["message": ["plain": ["_0": ["x": 1]]]]))))
        _ = try? await failing.attemptPairVerify()
        do {
            try await failing.validatePairing(record)
            XCTFail("非 new 状态下 validatePairing 应当被拒绝")
        } catch let error as RPPairingError {
            guard case .invalidState = error else {
                return XCTFail("应当是 invalidState，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
        _ = client
    }

    func testCloseClearsKeysAndClosesStream() async {
        let stream = ScriptStream()
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        await client.close()
        XCTAssertTrue(stream.didClose)
        do {
            _ = try client.preSharedKey
            XCTFail("关闭后取 PSK 应当被拒绝")
        } catch {
            // 预期抛出。
        }
    }

    // MARK: - pair-verify 失败路径

    private func sampleRecord() -> PairingRecord {
        PairingRecord(
            deviceName: "测试设备",
            identifier: "TEST-RELAY-IDENTIFIER",
            privateKey: Data(repeating: 0x42, count: 32),
            publicKey: Data(repeating: 0x24, count: 32),
            altIrk: Data(repeating: 0x11, count: 16),
            hostAltIRK: nil,
            deviceUDID: "",
            pairedAt: Date(timeIntervalSince1970: 0)
        )
    }

    private func pairingEvent(_ tlv: Data) -> Data {
        frame([
            "message": ["plain": ["_0": [
                "event": ["_0": ["pairingData": ["_0": ["data": tlv.base64EncodedString()]]]]
            ]]]
        ])
    }

    /// M2 带 ErrorResponse 时必须以 PairVerifyRejected 失败，并带上设备错误码。
    func testValidatePairingRejectsDeviceErrorInM2() async {
        let errorTLV = TLV8.encode([
            TLV8Entry(type: TLV8Type.state, data: Data([2])),
            TLV8Entry(type: TLV8Type.errorResponse, data: Data([0x03]))
        ])
        let stream = ScriptStream(pairingEvent(errorTLV))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            try await client.validatePairing(sampleRecord())
            XCTFail("设备返回错误时应当失败")
        } catch let error as PairVerifyRejected {
            XCTAssertEqual(error.code, 3, "应当带上设备错误码")
        } catch {
            XCTFail("应当是 PairVerifyRejected，实际 \(error)")
        }
    }

    /// M2 状态字节不是 2 说明双方状态机已错位，必须明确失败。
    func testValidatePairingRejectsWrongM2State() async {
        let wrongState = TLV8.encode([TLV8Entry(type: TLV8Type.state, data: Data([5]))])
        let stream = ScriptStream(pairingEvent(wrongState))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            try await client.validatePairing(sampleRecord())
            XCTFail("M2 状态不符时应当失败")
        } catch let error as RPPairingError {
            guard case .invalidStateByte = error else {
                return XCTFail("应当是 invalidStateByte，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testValidatePairingRejectsMissingDevicePublicKey() async {
        let onlyState = TLV8.encode([TLV8Entry(type: TLV8Type.state, data: Data([2]))])
        let stream = ScriptStream(pairingEvent(onlyState))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            try await client.validatePairing(sampleRecord())
            XCTFail("缺少设备临时公钥时应当失败")
        } catch let error as RPPairingError {
            guard case .invalidDevicePublicKey = error else {
                return XCTFail("应当是 invalidDevicePublicKey，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testValidatePairingRejectsShortDevicePublicKey() async {
        let tlv = TLV8.encode([
            TLV8Entry(type: TLV8Type.state, data: Data([2])),
            TLV8Entry(type: TLV8Type.publicKey, data: Data(repeating: 0x11, count: 31))
        ])
        let stream = ScriptStream(pairingEvent(tlv))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            try await client.validatePairing(sampleRecord())
            XCTFail("公钥长度不是 32 字节时应当失败")
        } catch let error as RPPairingError {
            guard case .invalidDevicePublicKey = error else {
                return XCTFail("应当是 invalidDevicePublicKey，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testValidatePairingRejectsUnexpectedPairingResponse() async {
        let stream = ScriptStream(frame(["message": ["plain": ["_0": ["event": ["_0": ["somethingElse": 1]]]]]]))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            try await client.validatePairing(sampleRecord())
            XCTFail("非 pairingData 响应应当失败")
        } catch let error as RPPairingError {
            guard case .unexpectedPairingResponse = error else {
                return XCTFail("应当是 unexpectedPairingResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 失败后必须关闭连接：密钥与序列号已不可信。
    func testValidatePairingFailureClosesStream() async {
        let wrongState = TLV8.encode([TLV8Entry(type: TLV8Type.state, data: Data([9]))])
        let stream = ScriptStream(pairingEvent(wrongState))
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        _ = try? await client.validatePairing(sampleRecord())
        XCTAssertTrue(stream.didClose, "pair-verify 失败必须关闭连接")
    }

    // MARK: - createTcpListener 约束

    func testCreateTcpListenerRequiresVerifiedState() async {
        let stream = ScriptStream()
        let client = RemotePairingClient(socket: RPPairingSocket(stream: stream))
        do {
            _ = try await client.createTcpListener()
            XCTFail("未验证时申请隧道端口应当被拒绝")
        } catch let error as RPPairingError {
            guard case .invalidState = error else {
                return XCTFail("应当是 invalidState，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 错误文案

    func testKeyErrorsHaveReadableDescriptions() {
        let errors: [RPPairingError] = [
            .frameTooLarge,
            .unexpectedMagic("xxxx"),
            .invalidEnvelope,
            .missingHandshake,
            .tunnelsDisabled,
            .invalidStateByte("M2 状态无效"),
            .invalidDevicePublicKey,
            .unexpectedPairingResponse,
            .invalidTunnelPort,
            .missingEncryptedResponse
        ]
        for error in errors {
            XCTAssertFalse((error.errorDescription ?? "").isEmpty, "\(error) 缺少可读描述")
        }
    }

    func testPairVerifyRejectedCarriesCode() {
        let rejected = PairVerifyRejected(code: 115, message: "设备不认这份配对记录")
        XCTAssertEqual(rejected.code, 115)
        XCTAssertEqual(rejected.errorDescription, "设备不认这份配对记录")
    }

    // MARK: - 脚本化字节流

    /// 读预设数据、记录写入与关闭状态的字节流。
    final class ScriptStream: ByteStream, @unchecked Sendable {
        private var toRead: Data
        private(set) var written = Data()
        private(set) var didClose = false

        init(_ data: Data = Data()) {
            toRead = data
        }

        func read(max: Int) async throws -> Data? {
            guard !toRead.isEmpty else { return nil }
            let take = min(max, toRead.count)
            let out = toRead.prefix(take)
            toRead.removeFirst(take)
            return Data(out)
        }

        func write(_ data: Data) async throws {
            written.append(data)
        }

        func close() async {
            didClose = true
        }
    }
}
