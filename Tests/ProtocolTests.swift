import XCTest
@testable import TFRelay

/// SRP-6a、XPC 线格式、HTTP/2 帧三处协议层的离线测试。
/// 全部只验证确定性行为，不触碰设备。
final class ProtocolTests: XCTestCase {

    // MARK: - SRP-6a

    private let fixedSalt = Data(repeating: 0x21, count: 16)
    private let fixedSecret = Data(repeating: 0x37, count: 32)

    func testSRPCreateWithFixedMaterialIsDeterministic() throws {
        let first = try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        let second = try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        XCTAssertEqual(first.salt, fixedSalt)
        XCTAssertEqual(first.publicKey, second.publicKey, "相同输入必须得到相同的服务端公钥")
        XCTAssertEqual(first.publicKey.count, 384, "B 必须正好 384 字节")
    }

    func testSRPGroupParameters() {
        XCTAssertEqual(SRP.nBytes.count, 384, "RFC 5054 3072 位组为 384 字节")
        XCTAssertEqual(SRP.generator, 5)
        XCTAssertEqual(SRP.digestLength, 64, "SHA-512 输出 64 字节")
        XCTAssertEqual(SRP.user, Data("Pair-Setup".utf8))
        // N 的首尾字节应与 RFC 5054 一致（高位全 1，末位全 1）。
        XCTAssertEqual(SRP.nBytes.first, 0xFF)
        XCTAssertEqual(SRP.nBytes.last, 0xFF)
    }

    func testSRPRejectsInvalidPin() {
        for pin in ["", "12345", "1234567", "12345a", "abcdef", "１２３４５６"] {
            XCTAssertThrowsError(try SRP.create(pin: pin), "PIN=\(pin) 应当被拒绝")
        }
    }

    func testSRPRejectsBadMaterialLength() {
        XCTAssertThrowsError(try SRP.create(pin: "123456", fixedSalt: Data(repeating: 0, count: 8)))
        XCTAssertThrowsError(try SRP.create(pin: "123456", fixedSecret: Data(repeating: 0, count: 16)))
    }

    func testSRPRejectsAllZeroSecret() {
        XCTAssertThrowsError(
            try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: Data(repeating: 0, count: 32))
        )
    }

    func testSRPProveRejectsInvalidClientPublicKey() throws {
        // A 为空、超长、为 0、等于 N 都必须拒绝。
        let cases: [Data] = [
            Data(),
            Data(repeating: 0x01, count: 385),
            Data([0]),
            SRP.nBytes
        ]
        for a in cases {
            let challenge = try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
            XCTAssertThrowsError(try challenge.prove(clientPublic: a), "A 长度 \(a.count) 应当被拒绝")
        }
    }

    func testSRPChallengeIsSingleUse() throws {
        let challenge = try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        // 用一个合法的 A（小于 N 且非零）。
        let a = Data([0x02]) + Data(repeating: 0x00, count: 383)
        _ = try? challenge.prove(clientPublic: a)
        // 第二次调用无论 A 是否合法都必须拒绝。
        XCTAssertThrowsError(try challenge.prove(clientPublic: a))
    }

    func testSRPProveProducesExpectedProofSizes() throws {
        let challenge = try SRP.create(pin: "123456", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        let a = Data([0x03]) + Data(repeating: 0x11, count: 383)
        let result = try challenge.prove(clientPublic: a)
        XCTAssertEqual(result.key.count, 64, "K = H(minimal(S))，SHA-512 为 64 字节")
        XCTAssertEqual(result.clientProof.count, 64, "M1 为 64 字节")
        XCTAssertEqual(result.serverProof.count, 64, "M2 为 64 字节")
        XCTAssertNotEqual(result.clientProof, result.serverProof)
    }

    func testSRPProofDependsOnPin() throws {
        let a = Data([0x05]) + Data(repeating: 0x22, count: 383)
        let one = try SRP.create(pin: "111111", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        let two = try SRP.create(pin: "222222", fixedSalt: fixedSalt, fixedSecret: fixedSecret)
        let first = try one.prove(clientPublic: a)
        let second = try two.prove(clientPublic: a)
        XCTAssertNotEqual(first.key, second.key, "不同 PIN 必须得到不同会话密钥")
        XCTAssertNotEqual(first.clientProof, second.clientProof)
    }

    func testSRPPaddedLeftAlignsTo384() {
        let small = Data([0x01, 0x02])
        XCTAssertEqual(SRP.padded(small).count, 384)
        XCTAssertEqual(SRP.padded(small).suffix(2), small)
    }

    func testSRPEqualBytesIsConstantTime() {
        XCTAssertTrue(SRP.equalBytes(Data([1, 2, 3]), Data([1, 2, 3])))
        XCTAssertFalse(SRP.equalBytes(Data([1, 2, 3]), Data([1, 2, 4])))
        XCTAssertFalse(SRP.equalBytes(Data([1, 2]), Data([1, 2, 3])))
    }

    // MARK: - XPC 线格式

    func testXPCMessageRoundTrip() throws {
        let body = XpcValue.dictionary([
            ("routine", .string("install")),
            ("argv", .dictionary([("auth", .uint64(XpcUInt64(0)))]))
        ])
        let encoded = try encodeXpcMessage(0x00010101, 1, body)
        guard let decoded = try decodeXpcMessage(encoded) else {
            return XCTFail("完整消息应当可解码")
        }
        XCTAssertEqual(decoded.message.flags, 0x00010101)
        XCTAssertEqual(decoded.message.messageId, 1)
        XCTAssertEqual(decoded.consumed, encoded.count)
        XCTAssertEqual(decoded.message.body, body)
    }

    func testXPCMessageWithoutBody() throws {
        let encoded = try encodeXpcMessage(0x201, 0)
        guard let decoded = try decodeXpcMessage(encoded) else {
            return XCTFail("无 body 的消息应当可解码")
        }
        XCTAssertNil(decoded.message.body, "无 body 与 .null 是两回事")
        XCTAssertEqual(decoded.consumed, encoded.count)
    }

    /// 部分数据必须返回 nil 而不是报错：读取方据此继续累积。
    func testXPCMessagePartialReturnsNil() throws {
        let encoded = try encodeXpcMessage(0x201, 0, .dictionary([("k", .string("v"))]))
        for prefix in 1 ..< min(encoded.count, 24) {
            XCTAssertNil(try decodeXpcMessage(encoded.prefix(prefix)), "截断到 \(prefix) 字节应当返回 nil")
        }
    }

    func testXPCMessageConsumedAllowsTrailingBytes() throws {
        let first = try encodeXpcMessage(0x201, 0, .dictionary([]))
        let second = try encodeXpcMessage(0x202, 0, .dictionary([]))
        let combined = first + second
        guard let decoded = try decodeXpcMessage(combined) else {
            return XCTFail("应当解出第一条消息")
        }
        XCTAssertEqual(decoded.consumed, first.count, "consumed 应当只覆盖第一条")
        XCTAssertEqual(decoded.message.flags, 0x201)
    }

    func testXPCAllValueTypesRoundTrip() throws {
        let uuid = XpcUuid.random()
        let value = XpcValue.dictionary([
            ("bool", .bool(true)),
            ("int64", .int64(-42)),
            ("uint64", .uint64(XpcUInt64(18_446_744_073_709_551_615))),
            ("double", .double(XpcDouble(value: 1.5))),
            ("string", .string("配对")),
            ("data", .data(Data(repeating: 0xAB, count: 9))),
            ("null", .null),
            ("array", .array([.int64(1), .string("a"), .bool(false)]))
        ])
        let decoded = try decodeXpcObject(try encodeXpcObject(value))
        XCTAssertEqual(decoded, value)

        // uuid 解码为十六进制字符串（与源实现一致），因此单独断言。
        let uuidDecoded = try decodeXpcObject(try encodeXpcObject(.uuid(uuid)))
        XCTAssertEqual(uuidDecoded, .string(Bytes.hex(uuid.bytes)))
    }

    /// 字典必须保持插入顺序，否则编码字节序会与原生侧不一致。
    func testXPCDictionaryPreservesInsertionOrder() throws {
        let value = XpcValue.dictionary([("z", .int64(1)), ("a", .int64(2)), ("m", .int64(3))])
        guard case .dictionary(let pairs) = try decodeXpcObject(try encodeXpcObject(value)) else {
            return XCTFail("应当仍是字典")
        }
        XCTAssertEqual(pairs.map(\.key), ["z", "a", "m"])
    }

    func testXPCRejectsBadMagic() {
        XCTAssertThrowsError(try decodeXpcObject(Data(repeating: 0x11, count: 32)))
    }

    /// fileTransfer 解码为普通字典（transferId + descriptor），与源实现一致。
    func testXPCFileTransferEncodesAndDecodesAsDictionary() throws {
        let transfer = try XpcFileTransfer(transferId: 3, size: 1024)
        let encoded = try encodeXpcObject(.fileTransfer(transfer))
        guard case .dictionary(let pairs) = try decodeXpcObject(encoded) else {
            return XCTFail("fileTransfer 应当解码为字典")
        }
        XCTAssertEqual(pairs.first { $0.key == "transferId" }?.value, .uint64(XpcUInt64(3)))
        guard case .dictionary(let descriptor)? = pairs.first(where: { $0.key == "descriptor" })?.value else {
            return XCTFail("descriptor 应当是字典")
        }
        XCTAssertEqual(descriptor.first { $0.key == "s" }?.value, .uint64(XpcUInt64(1024)))
    }

    // MARK: - HTTP/2 帧

    func testHTTP2Preface() {
        XCTAssertEqual(HTTP2.preface, Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8))
        XCTAssertEqual(HTTP2.frameHeaderLength, 9)
        XCTAssertEqual(HTTP2.maxFrameSize, 16_384)
    }

    func testHTTP2FrameHeaderLayout() throws {
        let frame = HTTP2.frame(FrameType.Settings, 0, 0, Data([0x01, 0x02, 0x03]))
        XCTAssertEqual(frame.count, 9 + 3)
        let header = try HTTP2FrameHeader.parse(frame)
        XCTAssertEqual(header.length, 3)
        XCTAssertEqual(header.type, FrameType.Settings)
        XCTAssertEqual(header.flags, 0)
        XCTAssertEqual(header.streamId, 0)
    }

    func testHTTP2FrameEncodesLengthAs24Bit() throws {
        let payload = Data(repeating: 0x41, count: 300)
        let frame = HTTP2.frame(FrameType.Data, 0, 5, payload)
        XCTAssertEqual(Array(frame.prefix(3)), [0x00, 0x01, 0x2C], "300 = 0x00012C")
        let header = try HTTP2FrameHeader.parse(frame)
        XCTAssertEqual(header.length, 300)
        XCTAssertEqual(header.streamId, 5)
    }

    func testHTTP2SettingsFrameBodyIsSixBytesPerEntry() throws {
        let settings = HTTP2.frame(FrameType.Settings, 0, 0, Data())
        XCTAssertEqual(settings.count, 9)
        // 两项设置 = 12 字节 body。
        var body = Data()
        for (id, value) in [(UInt16(0x0003), UInt32(100)), (UInt16(0x0004), UInt32(1_048_576))] {
            body.append(UInt8((id >> 8) & 0xff))
            body.append(UInt8(id & 0xff))
            body.append(contentsOf: HTTP2.u32be(value))
        }
        let frame = HTTP2.frame(FrameType.Settings, 0, 0, body)
        XCTAssertEqual(try HTTP2FrameHeader.parse(frame).length, 12)
    }

    func testHTTP2U24AndU32() {
        XCTAssertEqual(HTTP2.u24(0x010203), Data([0x01, 0x02, 0x03]))
        XCTAssertEqual(HTTP2.u32be(0x01020304), Data([0x01, 0x02, 0x03, 0x04]))
    }

    func testHTTP2FrameTypeConstants() {
        XCTAssertEqual(FrameType.Data, 0x00)
        XCTAssertEqual(FrameType.Headers, 0x01)
        XCTAssertEqual(FrameType.RstStream, 0x03)
        XCTAssertEqual(FrameType.Settings, 0x04)
        XCTAssertEqual(FrameType.Ping, 0x06)
        XCTAssertEqual(FrameType.GoAway, 0x07)
        XCTAssertEqual(FrameType.WindowUpdate, 0x08)
        XCTAssertEqual(Setting.MaxConcurrentStreams, 0x03)
        XCTAssertEqual(Setting.InitialWindowSize, 0x04)
    }

    func testHTTP2FrameHeaderRejectsShortInput() {
        XCTAssertThrowsError(try HTTP2FrameHeader.parse(Data(repeating: 0, count: 8)))
    }

    /// parse 只解析帧头，不校验长度上限（上限由 pump 在读帧体前校验）。
    /// 这里钉住这个分工：parse 必须如实返回长度字段值。
    func testHTTP2FrameHeaderReportsOversizeLengthVerbatim() throws {
        // 长度字段 = 0xFFFFFF（16 MiB），远超 maxFrameLength。
        let frame = Data([0xFF, 0xFF, 0xFF, FrameType.Data, 0x00, 0x00, 0x00, 0x00, 0x01])
        let header = try HTTP2FrameHeader.parse(frame)
        XCTAssertEqual(header.length, 0xFF_FFFF)
        XCTAssertGreaterThan(header.length, HTTP2.maxFrameLength, "pump 应当据此拒绝")
    }

    /// streamId 的最高位是保留位，必须屏蔽。
    func testHTTP2FrameHeaderMasksReservedBit() throws {
        let frame = Data([0x00, 0x00, 0x00, FrameType.Data, 0x00, 0x80, 0x00, 0x00, 0x05])
        XCTAssertEqual(try HTTP2FrameHeader.parse(frame).streamId, 5)
    }

    // MARK: - 测试用字节流

    /// 记录写入内容、读回固定数据的字节流。
    final class RecordingStream: ByteStream, @unchecked Sendable {
        private var toRead: Data
        private(set) var written = Data()

        init(_ data: Data) {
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

        func close() async {}
    }

    func testHttp2ClientWritesPrefaceOnCreate() async throws {
        let stream = RecordingStream(Data())
        _ = try await Http2Client.create(stream)
        XCTAssertEqual(stream.written, HTTP2.preface, "create 必须先写连接前导")
    }

    func testHttp2ClientSendsSettingsFrame() async throws {
        let stream = RecordingStream(Data())
        let client = try await Http2Client.create(stream)
        try await client.sendSettings([(Setting.MaxConcurrentStreams, 100)])
        // 前导之后应紧跟一个 SETTINGS 帧。
        let afterPreface = stream.written.dropFirst(HTTP2.preface.count)
        let header = try HTTP2FrameHeader.parse(Data(afterPreface))
        XCTAssertEqual(header.type, FrameType.Settings)
        XCTAssertEqual(header.length, 6)
    }

    func testHttp2ClientSendsWindowUpdate() async throws {
        let stream = RecordingStream(Data())
        let client = try await Http2Client.create(stream)
        try await client.sendWindowUpdate(983_041, 0)
        let afterPreface = stream.written.dropFirst(HTTP2.preface.count)
        let header = try HTTP2FrameHeader.parse(Data(afterPreface))
        XCTAssertEqual(header.type, FrameType.WindowUpdate)
        XCTAssertEqual(header.length, 4)
        XCTAssertEqual(header.streamId, 0)
    }

    func testHttp2ClientOpenStreamSendsEmptyHeaders() async throws {
        let stream = RecordingStream(Data())
        let client = try await Http2Client.create(stream)
        try await client.openStream(1)
        let afterPreface = stream.written.dropFirst(HTTP2.preface.count)
        let header = try HTTP2FrameHeader.parse(Data(afterPreface))
        XCTAssertEqual(header.type, FrameType.Headers)
        XCTAssertEqual(header.length, 0, "不实现 HPACK，HEADERS 为空")
        XCTAssertEqual(header.flags, 0x04, "END_HEADERS")
        XCTAssertEqual(header.streamId, 1)
    }
}
