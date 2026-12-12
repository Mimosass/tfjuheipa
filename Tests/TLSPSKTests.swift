import XCTest
@testable import TFRelay

/// TLS 1.3 PSK 客户端的离线测试。
///
/// 握手本身需要对端配合，这里不重写服务端；只钉住**客户端自身的确定性行为**：
/// 编码辅助函数、配置校验、状态机前置条件、记录层边界、alert 可读名字。
/// 这些正是 issue #1 第一个风险点（PSK identity）相关的代码路径。
final class TLSPSKTests: XCTestCase {

    private func configuration(
        identity: Data = Data("tf-relay".utf8),
        preSharedKey: Data = Data(repeating: 0x42, count: 32)
    ) -> TLSPSKClient.Configuration {
        TLSPSKClient.Configuration(identity: identity, preSharedKey: preSharedKey)
    }

    private func client(_ stream: ByteStream, _ config: TLSPSKClient.Configuration? = nil) -> TLSPSKClient {
        TLSPSKClient(stream: stream, configuration: config ?? configuration())
    }

    // MARK: - 编码辅助

    func testLengthPrefixes() {
        XCTAssertEqual(TLSWire.u8(0xAB), Data([0xAB]))
        XCTAssertEqual(TLSWire.u16(0x1234), Data([0x12, 0x34]))
        XCTAssertEqual(TLSWire.u24(0x010203), Data([0x01, 0x02, 0x03]))
        XCTAssertEqual(TLSWire.u32(0x01020304), Data([0x01, 0x02, 0x03, 0x04]))
    }

    func testVectorEncodersPrependCorrectWidth() {
        let body = Data([0xAA, 0xBB, 0xCC])
        XCTAssertEqual(TLSWire.vec8(body), Data([0x03, 0xAA, 0xBB, 0xCC]))
        XCTAssertEqual(TLSWire.vec16(body), Data([0x00, 0x03, 0xAA, 0xBB, 0xCC]))
        XCTAssertEqual(TLSWire.vec24(body), Data([0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC]))
    }

    func testVectorEncodersHandleEmptyBody() {
        XCTAssertEqual(TLSWire.vec8(Data()), Data([0x00]))
        XCTAssertEqual(TLSWire.vec16(Data()), Data([0x00, 0x00]))
        XCTAssertEqual(TLSWire.vec24(Data()), Data([0x00, 0x00, 0x00]))
    }

    func testExtensionLayout() {
        let body = Data([0x01, 0x02])
        XCTAssertEqual(TLSWire.ext(0x002b, body), Data([0x00, 0x2b, 0x00, 0x02, 0x01, 0x02]))
    }

    func testRecordHeaderLayout() {
        let header = TLSWire.recordHeader(type: 22, length: 0x0102)
        XCTAssertEqual(header, Data([22, 0x03, 0x03, 0x01, 0x02]))
    }

    func testHandshakeMessageLayout() {
        let body = Data([0xFF])
        XCTAssertEqual(TLSWire.handshakeMessage(type: 1, body: body), Data([0x01, 0x00, 0x00, 0x01, 0xFF]))
    }

    func testJoinConcatenates() {
        XCTAssertEqual(TLSWire.join([Data([1]), Data([2, 3]), Data()]), Data([1, 2, 3]))
        XCTAssertEqual(TLSWire.join([]), Data())
    }

    // MARK: - 配置校验

    func testRejectsWrongPSKLength() async {
        for length in [0, 16, 31, 33, 64] {
            let stream = TestStream()
            let subject = client(stream, configuration(preSharedKey: Data(repeating: 0, count: length)))
            do {
                try await subject.handshake()
                XCTFail("PSK 长度 \(length) 应当被拒绝")
            } catch let error as TLSPSKError {
                guard case .invalidConfiguration = error else {
                    return XCTFail("应当是 invalidConfiguration，实际 \(error)")
                }
            } catch {
                XCTFail("意外错误：\(error)")
            }
        }
    }

    /// 外部 PSK 的 identity 是双方约定的标签，可以为空（个别实现就用空 identity），
    /// 但不能超过 uint16 长度上限。
    func testIdentityLengthBounds() async {
        // 空 identity 允许：不抢先在本地拦截，交给设备给出线级答案。
        let empty = client(TestStream(), configuration(identity: Data()))
        // 握手会因对端无响应而超时或流关闭，但不能是 invalidConfiguration。
        do {
            try await empty.handshake()
        } catch let error as TLSPSKError {
            if case .invalidConfiguration = error {
                XCTFail("空 identity 不应被本地拒绝")
            }
        } catch {}

        // 超长 identity 必须拒绝。
        let tooLong = client(TestStream(), configuration(identity: Data(repeating: 0x41, count: 70_000)))
        do {
            try await tooLong.handshake()
            XCTFail("超长 identity 应当被拒绝")
        } catch let error as TLSPSKError {
            guard case .invalidConfiguration = error else {
                return XCTFail("应当是 invalidConfiguration，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testRejectsNonPositiveHandshakeTimeout() async {
        var config = configuration()
        config.handshakeTimeout = 0
        let subject = client(TestStream(), config)
        do {
            try await subject.handshake()
            XCTFail("零超时应当被拒绝")
        } catch let error as TLSPSKError {
            guard case .invalidConfiguration = error else {
                return XCTFail("应当是 invalidConfiguration，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 状态机前置条件

    func testReadBeforeHandshakeThrows() async {
        let subject = client(TestStream())
        do {
            _ = try await subject.read(max: 16)
            XCTFail("握手前 read 应当抛出")
        } catch let error as TLSPSKError {
            guard case .handshakeIncomplete = error else {
                return XCTFail("应当是 handshakeIncomplete，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testWriteBeforeHandshakeThrows() async {
        let subject = client(TestStream())
        do {
            try await subject.write(Data([0x01]))
            XCTFail("握手前 write 应当抛出")
        } catch let error as TLSPSKError {
            guard case .handshakeIncomplete = error else {
                return XCTFail("应当是 handshakeIncomplete，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testReadRejectsNonPositiveMax() async {
        let subject = client(TestStream())
        for size in [0, -1] {
            do {
                _ = try await subject.read(max: size)
                XCTFail("read(max: \(size)) 应当抛出")
            } catch let error as TLSPSKError {
                guard case .invalidReadSize = error else {
                    return XCTFail("应当是 invalidReadSize，实际 \(error)")
                }
            } catch {
                XCTFail("意外错误：\(error)")
            }
        }
    }

    /// 握手失败后连接必须关闭：此时密钥与序列号已不可信，不能复用。
    func testHandshakeFailureClosesStream() async {
        let stream = TestStream(closeImmediately: true)
        let subject = client(stream)
        do {
            try await subject.handshake()
            XCTFail("对端立即关闭时握手应当失败")
        } catch {
            XCTAssertTrue(stream.didClose, "握手失败必须关闭底层流")
        }
    }

    // MARK: - 记录层边界

    func testRejectsBadRecordVersion() async {
        // 外层记录头：type=22, version=0x0302（不是 0x0303）, length=4。
        let stream = TestStream(Data([22, 0x03, 0x02, 0x00, 0x04, 0, 0, 0, 0]))
        let subject = client(stream)
        do {
            try await subject.handshake()
            XCTFail("错误版本应当被拒绝")
        } catch let error as TLSPSKError {
            guard case .badRecordVersion = error else {
                return XCTFail("应当是 badRecordVersion，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 接收方必须**完全忽略** legacy_record_version（RFC 8446 §5.1）。
    ///
    /// 规范原句：「This field is deprecated and MUST be ignored for all
    /// purposes」——任何取值都不得影响接受或拒绝结果。用白名单放行
    /// 0x0301/0x0303 仍是近似实现，这里对多个取值逐一验证。
    func testIgnoresRecordVersionEntirely() async {
        // type=22(handshake), length=4：内容不是合法 ServerHello，
        // 所以预期错误来自后续解析，而不是版本校验。
        for version: UInt16 in [0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0xFFFF] {
            let high = UInt8(truncatingIfNeeded: version >> 8)
            let low = UInt8(truncatingIfNeeded: version)
            let stream = TestStream(Data([22, high, low, 0x00, 0x04, 0, 0, 0, 0]))
            let subject = client(stream)
            do {
                try await subject.handshake()
                XCTFail("内容不是合法 ServerHello，应当在后续解析失败（版本 0x\(String(format: "%04x", version))）")
            } catch let error as TLSPSKError {
                if case .badRecordVersion = error {
                    XCTFail("必须忽略记录版本 0x\(String(format: "%04x", version))（RFC 8446 §5.1）")
                }
                // 其他 TLSPSKError 是预期的：版本校验不再参与。
            } catch {
                // 非 TLSPSKError 同样说明版本没有拦截。
            }
        }
    }

    /// 初始 ClientHello 的记录版本必须是 0x0301（§5.1 SHOULD）。
    func testInitialClientHelloUsesLegacyRecordVersion() async {
        // 抓取握手发出的第一条记录头。
        let stream = TestStream(Data())
        let subject = client(stream)
        // 握手会失败（对端无响应），但已发出的字节应留在 stream 里。
        _ = try? await subject.handshake()

        let sent = stream.written
        guard sent.count >= 3 else {
            return XCTFail("应当已发出 ClientHello 记录头，实际 \(sent.count) 字节")
        }
        XCTAssertEqual(sent[0], 22, "第一条记录应是 handshake")
        let version = UInt16(sent[1]) << 8 | UInt16(sent[2])
        XCTAssertEqual(
            version, 0x0301,
            "初始 ClientHello 的记录版本应为 0x0301（RFC 8446 §5.1 SHOULD），实际 0x\(String(format: "%04x", version))"
        )
    }

    /// ClientHello 里的 legacy_version 字段仍必须是 0x0303（§4.1.2 MUST）。
    func testClientHelloLegacyVersionFieldIs0303() async {
        let stream = TestStream(Data())
        let subject = client(stream)
        _ = try? await subject.handshake()

        let sent = stream.written
        // 记录头 5 字节 + 握手头 4 字节，之后就是 ClientHello body 的 legacy_version。
        guard sent.count >= 11 else {
            return XCTFail("ClientHello 太短：\(sent.count) 字节")
        }
        let legacyVersion = UInt16(sent[9]) << 8 | UInt16(sent[10])
        XCTAssertEqual(
            legacyVersion, 0x0303,
            "ClientHello.legacy_version 必须 0x0303（§4.1.2），实际 0x\(String(format: "%04x", legacyVersion))"
        )
    }

    func testRejectsRecordOverflow() async {
        // 长度字段 0xFFFF 远超 TLS 1.3 允许的 2^14 + 256。
        let stream = TestStream(Data([22, 0x03, 0x03, 0xFF, 0xFF]) + Data(repeating: 0, count: 32))
        let subject = client(stream)
        do {
            try await subject.handshake()
            XCTFail("超长记录应当被拒绝")
        } catch let error as TLSPSKError {
            guard case .recordOverflow = error else {
                return XCTFail("应当是 recordOverflow，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testRejectsTruncatedRecord() async {
        // 声明 100 字节但只给 4 字节。
        let stream = TestStream(Data([22, 0x03, 0x03, 0x00, 0x64, 0, 0, 0, 0]))
        let subject = client(stream)
        do {
            try await subject.handshake()
            XCTFail("截断记录应当被拒绝")
        } catch let error as TLSPSKError {
            switch error {
            case .truncatedRecord, .streamClosed:
                break // 两者都是可接受的判定
            default:
                XCTFail("应当是 truncatedRecord 或 streamClosed，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 握手阶段收到 application_data 记录属于顺序违例。
    func testRejectsUnexpectedRecordTypeDuringHandshake() async {
        // type=23 (application_data) 在握手阶段不该出现。
        let stream = TestStream(Data([23, 0x03, 0x03, 0x00, 0x02, 0x00, 0x00]))
        let subject = client(stream)
        do {
            try await subject.handshake()
            XCTFail("握手阶段的 application_data 应当被拒绝")
        } catch let error as TLSPSKError {
            switch error {
            case .unexpectedRecord, .decryptFailed, .malformed:
                break // 明文阶段无法解密，判定为这三者之一都合理
            default:
                XCTFail("应当是记录层错误，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - alert 可读名字

    /// issue #1 的判定依赖 alert 名：错误描述必须带上可读名字。
    func testServerAlertCarriesReadableDescription() {
        let cases: [(UInt8, String)] = [
            (115, "unknown_psk_identity"),
            (51, "decrypt_error"),
            (40, "handshake_failure"),
            (47, "illegal_parameter"),
            (0, "close_notify"),
            (20, "bad_record_mac")
        ]
        for (code, expected) in cases {
            let error = TLSPSKError.serverAlert(level: 2, description: code)
            let text = error.errorDescription ?? ""
            XCTAssertTrue(
                text.contains(expected),
                "alert \(code) 的描述应包含 \(expected)，实际：\(text)"
            )
        }
    }

    func testServerAlertForUnknownCodeStillReadable() {
        let text = TLSPSKError.serverAlert(level: 2, description: 250).errorDescription ?? ""
        XCTAssertFalse(text.isEmpty, "未知 alert 也必须给出可读描述")
        XCTAssertTrue(text.contains("250"), "应包含原始数值便于排查")
    }

    /// 关键错误必须有可读文案，不能只有裸枚举。
    func testKeyErrorsHaveReadableDescriptions() {
        let errors: [TLSPSKError] = [
            .pskNotAccepted,
            .pskIdentityMismatch(1),
            .helloRetryRequestUnsupported,
            .unsupportedVersion(0x0303),
            .unsupportedCipherSuite(0x1303),
            .pskHashMismatch(cipherSuite: 0x1302, pskHashBytes: 32),
            .unsupportedGroup(0x0017),
            .finishedMismatch("verify_data"),
            .alreadyHandshaken,
            .invalidReadSize
        ]
        for error in errors {
            let text = error.errorDescription ?? ""
            XCTAssertFalse(text.isEmpty, "\(error) 缺少可读描述")
        }
    }

    func testPskNotAcceptedMessageGuidesIdentityCheck() {
        let text = TLSPSKError.pskNotAccepted.errorDescription ?? ""
        XCTAssertTrue(
            text.contains("PSK") || text.contains("identity"),
            "应提示这是 PSK/identity 相关问题，实际：\(text)"
        )
    }

    // MARK: - 测试用字节流

    /// 按预设数据应答、记录写入与关闭状态的字节流。
    final class TestStream: ByteStream, @unchecked Sendable {
        private var toRead: Data
        private let closeImmediately: Bool
        private(set) var written = Data()
        private(set) var didClose = false

        init(_ data: Data = Data(), closeImmediately: Bool = false) {
            toRead = data
            self.closeImmediately = closeImmediately
        }

        func read(max: Int) async throws -> Data? {
            if closeImmediately { return nil }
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
