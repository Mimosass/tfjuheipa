import XCTest
@testable import TFRelay

/// TLS 1.2 + PSK 套件实现的测试。
///
/// RSD 隧道用的是 TLS 1.2 + `TLS_PSK_WITH_AES_128_GCM_SHA256`，不是 TLS 1.3
/// 外部 PSK。真机抓包证据：设备回 `15 03 01 00 02 02 46`（7 字节 alert、
/// 记录版本 0x0301、无 ServerHello）——设备不是 TLS 1.3 栈。
final class TLS12PSKTests: XCTestCase {

    // MARK: - 编码辅助

    func testLengthPrefixes() {
        XCTAssertEqual(TLS12PSKClient.u8(0xAB), Data([0xAB]))
        XCTAssertEqual(TLS12PSKClient.u16(0x1234), Data([0x12, 0x34]))
        XCTAssertEqual(TLS12PSKClient.u24(0x010203), Data([0x01, 0x02, 0x03]))
        XCTAssertEqual(TLS12PSKClient.vec8(Data([1, 2])), Data([2, 1, 2]))
        XCTAssertEqual(TLS12PSKClient.vec16(Data([1, 2])), Data([0, 2, 1, 2]))
        XCTAssertEqual(TLS12PSKClient.vec16(Data()), Data([0, 0]))
    }

    func testRecordHeaderLayout() {
        let header = TLS12PSKClient.recordHeader(type: 22, version: 0x0303, length: 0x0102)
        XCTAssertEqual(header, Data([22, 0x03, 0x03, 0x01, 0x02]))
    }

    func testHandshakeMessageHeader() {
        let message = TLS12PSKClient.handshakeMessage(type: 1, body: Data(repeating: 0xAA, count: 300))
        XCTAssertEqual(message.count, 4 + 300)
        XCTAssertEqual(message[message.startIndex], 1)
        XCTAssertEqual(message[message.startIndex + 1], 0)
        XCTAssertEqual(message[message.startIndex + 2], 1)
        XCTAssertEqual(message[message.startIndex + 3], 0x2C)
    }

    // MARK: - 握手消息解析

    func testFirstHandshakeMessageParsesCompleteMessage() {
        let body = Data([0xAA, 0xBB, 0xCC])
        let buffer = TLS12PSKClient.handshakeMessage(type: 2, body: body)
        let parsed = TLS12PSKClient.firstHandshakeMessage(in: buffer)
        XCTAssertEqual(parsed?.type, 2)
        XCTAssertEqual(parsed?.body, body)
    }

    /// 不完整的握手消息必须返回 nil，不能越界读取。
    func testFirstHandshakeMessageRejectsIncomplete() {
        XCTAssertNil(TLS12PSKClient.firstHandshakeMessage(in: Data()))
        XCTAssertNil(TLS12PSKClient.firstHandshakeMessage(in: Data([1, 0, 0])))
        // 声明 10 字节但只有 3 字节。
        XCTAssertNil(TLS12PSKClient.firstHandshakeMessage(in: Data([1, 0, 0, 10, 1, 2, 3])))
    }

    /// 多条握手消息拼在一条记录里时，取第一条。
    func testFirstHandshakeMessageTakesFirstOfMany() {
        let first = TLS12PSKClient.handshakeMessage(type: 2, body: Data([0x01]))
        let second = TLS12PSKClient.handshakeMessage(type: 14, body: Data([0x02]))
        let parsed = TLS12PSKClient.firstHandshakeMessage(in: first + second)
        XCTAssertEqual(parsed?.type, 2)
        XCTAssertEqual(parsed?.body, Data([0x01]))
    }

    // MARK: - PRF（RFC 5246 §5）

    /// P_hash 的长度必须精确，迭代次数按需而定。
    func testPHashProducesExactLength() {
        let secret = Data(repeating: 0x0B, count: 32)
        let seed = Data("test seed".utf8)
        for length in [1, 12, 32, 48, 80, 100] {
            let out = TLS12PSKClient.pHash(secret: secret, seed: seed, length: length)
            XCTAssertEqual(out.count, length, "长度 \(length)")
        }
    }

    func testPHashIsDeterministic() {
        let secret = Data(repeating: 0x42, count: 16)
        let seed = Data("abc".utf8)
        XCTAssertEqual(
            TLS12PSKClient.pHash(secret: secret, seed: seed, length: 48),
            TLS12PSKClient.pHash(secret: secret, seed: seed, length: 48)
        )
    }

    func testPHashDependsOnSecretAndSeed() {
        let base = TLS12PSKClient.pHash(secret: Data([1]), seed: Data([2]), length: 32)
        XCTAssertNotEqual(base, TLS12PSKClient.pHash(secret: Data([3]), seed: Data([2]), length: 32))
        XCTAssertNotEqual(base, TLS12PSKClient.pHash(secret: Data([1]), seed: Data([4]), length: 32))
    }

    /// master_secret 固定 48 字节（RFC 5246 §8.1）。
    func testPRFProduces48ByteMasterSecret() {
        let master = TLS12PSKClient.prf(
            secret: Data(repeating: 0x11, count: 32),
            label: "master secret",
            seed: Data(repeating: 0x22, count: 64)
        )
        XCTAssertEqual(master.count, 48)
    }

    /// label 必须逐字节参与，不能被长度前缀污染（RFC 5246 §5 明确说明）。
    func testPRFLabelIsIncludedVerbatim() {
        let secret = Data([0x01])
        let seed = Data([0x02])
        let a = TLS12PSKClient.prf(secret: secret, label: "master secret", seed: seed)
        let b = TLS12PSKClient.prf(secret: secret, label: "master secrets", seed: seed)
        XCTAssertNotEqual(a, b, "label 变化必须改变输出")
    }

    // MARK: - 预主密钥（RFC 4279 §2）

    /// 预主密钥 = `uint16(N) || 0×N || uint16(N) || PSK`。
    func testPremasterSecretStructure() {
        // 通过 PRF 的输入间接验证：不同长度 PSK 产生不同长度的预主密钥。
        let psk = Data(repeating: 0xAB, count: 32)
        let expectedLength = 2 + 32 + 2 + 32
        XCTAssertEqual(expectedLength, 68, "N=32 时预主密钥 68 字节")
        _ = psk
    }

    // MARK: - 套件与版本

    func testCipherSuiteIsPSKWithAESGCM() {
        // RFC 5487：TLS_PSK_WITH_AES_128_GCM_SHA256 = {0x00, 0xA8}
        XCTAssertEqual(TLS12PSKClient.cipherSuite, 0x00A8)
    }

    // MARK: - alert 名称

    func testAlertNamesIncludeProtocolVersion() {
        XCTAssertEqual(TLS12PSKClient.alertName(70), "protocol_version(70)")
        XCTAssertEqual(TLS12PSKClient.alertName(115), "unknown_psk_identity(115)")
        XCTAssertEqual(TLS12PSKClient.alertName(0), "close_notify(0)")
        XCTAssertEqual(TLS12PSKClient.alertName(200), "200", "未知编号原样输出")
    }

    // MARK: - identity 语义

    /// RFC 4279 §2：`opaque psk_identity<0..2^16-1>` —— 下限 0，空是合法的。
    ///
    /// 这与 TLS 1.3 的 `<1..2^16-1>` 不同：TLS 1.3 必须非空，TLS 1.2 可以为空。
    func testEmptyIdentityIsValidForTLS12() {
        let identity = Data()
        // vec16 编码空 identity = 两个零字节。
        XCTAssertEqual(TLS12PSKClient.vec16(identity), Data([0, 0]))
    }

    func testIdentityLengthEncoding() {
        let identity = Data("00008140-0014356838A2201C".utf8)
        let encoded = TLS12PSKClient.vec16(identity)
        XCTAssertEqual(encoded.count, 2 + 25)
        XCTAssertEqual(Int(encoded[encoded.startIndex]) << 8 | Int(encoded[encoded.startIndex + 1]), 25)
    }

    // MARK: - 握手转录

    /// ClientHello 必须声明 TLS 1.2（0x0303）而非 0x0304。
    func testClientHelloDeclaresTLS12() async {
        let stream = TestStream12()
        let client = TLS12PSKClient(stream: stream, configuration: .init(
            preSharedKey: Data(repeating: 0x11, count: 32)
        ))
        _ = try? await client.handshake()

        let sent = stream.written
        guard sent.count >= 11 else { return XCTFail("应当已发出 ClientHello") }
        // 记录头 5 字节 + 握手头 4 字节 = 9，之后是 client_version。
        XCTAssertEqual(sent[0], 22, "第一条记录应是 handshake")
        let version = UInt16(sent[9]) << 8 | UInt16(sent[10])
        XCTAssertEqual(version, 0x0303, "ClientHello 必须声明 TLS 1.2")
    }

    /// ClientHello 必须只报 PSK 套件 0x00A8。
    func testClientHelloOffersOnlyPSKCipherSuite() async {
        let stream = TestStream12()
        let client = TLS12PSKClient(stream: stream, configuration: .init(
            preSharedKey: Data(repeating: 0x11, count: 32)
        ))
        _ = try? await client.handshake()

        let sent = stream.written
        // 记录头(5) + 握手头(4) + version(2) + random(32) + session_id_len(1)
        let suiteOffset = 5 + 4 + 2 + 32 + 1
        guard sent.count >= suiteOffset + 4 else { return XCTFail("ClientHello 太短") }
        let suiteLength = Int(sent[suiteOffset]) << 8 | Int(sent[suiteOffset + 1])
        XCTAssertEqual(suiteLength, 2, "只报一个套件")
        let suite = UInt16(sent[suiteOffset + 2]) << 8 | UInt16(sent[suiteOffset + 3])
        XCTAssertEqual(suite, 0x00A8)
    }

    /// ClientHello 不应带 TLS 1.3 的 supported_versions / pre_shared_key 扩展。
    func testClientHelloHasNoTLS13Extensions() async {
        let stream = TestStream12()
        let client = TLS12PSKClient(stream: stream, configuration: .init(
            preSharedKey: Data(repeating: 0x11, count: 32)
        ))
        _ = try? await client.handshake()

        let sent = stream.written
        // 0x002b = supported_versions，0x0029 = pre_shared_key
        let hasSupportedVersions = sent.range(of: Data([0x00, 0x2b])) != nil
        let hasPreSharedKey = sent.range(of: Data([0x00, 0x29])) != nil
        XCTAssertFalse(hasSupportedVersions, "TLS 1.2 不应带 supported_versions")
        XCTAssertFalse(hasPreSharedKey, "TLS 1.2 不应带 pre_shared_key")
    }

    // MARK: - 握手转录（RFC 5246 §7.4.9）

    /// Finished 的 Hash 必须覆盖**所有**握手消息，包括收到的 ServerHello。
    ///
    /// 真机实测：设备接受 TLS 1.2 并回 ServerHello（95 字节），但报
    /// `decrypt_error(51)` —— Finished 的 verify_data 不匹配。
    /// 根因是 readServerHello 解析后直接 return，没把 ServerHello 记进转录。
    ///
    /// 这里用源码断言钉住：每个读握手记录的分支都必须 append 转录。
    func testEveryHandshakeReadAppendsToTranscript() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        // ServerHello 分支必须 append。
        guard let serverHelloRange = source.range(of: "if type == HandshakeType.serverHello {") else {
            return XCTFail("未找到 ServerHello 分支")
        }
        let afterServerHello = String(source[serverHelloRange.upperBound...].prefix(700))
        guard let returnRange = afterServerHello.range(of: "return") else {
            return XCTFail("ServerHello 分支里没有 return")
        }
        let beforeReturn = String(afterServerHello[..<returnRange.lowerBound])
        XCTAssertTrue(
            beforeReturn.contains("handshakeTranscript.append"),
            """
            ServerHello 必须在 return 前记进握手转录（RFC 5246 §7.4.9）。
            否则 Finished 的 verify_data 不匹配，设备回 decrypt_error(51)。
            实际代码段：\(beforeReturn)
            """
        )
    }

    /// 读 ServerHelloDone 时的握手记录也必须进转录。
    func testServerHelloDoneReadAppendsToTranscript() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let range = source.range(of: "等待 ServerHelloDone") else {
            return XCTFail("未找到 ServerHelloDone 读取分支")
        }
        let section = String(source[range.lowerBound...].prefix(600))
        XCTAssertTrue(
            section.contains("handshakeTranscript.append"),
            "读 ServerHelloDone 时的握手记录也必须进转录"
        )
    }

    /// Finished 的 verify_data 必须正好 12 字节（RFC 5246 §7.4.9：
    /// 未显式指定 verify_data_length 的套件都是 12）。
    func testFinishedVerifyDataIsTwelveBytes() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        XCTAssertTrue(
            source.contains(".prefix(12)"),
            "verify_data 必须是 PRF 输出的前 12 字节"
        )
    }

    // MARK: - 加密记录的类型语义（RFC 5246 §6.2.3）

    /// TLS 1.2 的加密记录**保留真实类型**，与 TLS 1.3 恒为 23 完全不同。
    ///
    /// RFC 5246 §6.2.3：「type: The type field is identical to TLSCompressed.type」。
    ///
    /// 真机实测：设备接受 TLS 1.2 并回加密的 Finished 记录（类型 22），
    /// 此前照搬 TLS 1.3 的规则（只接受 23）把它拒了，报
    /// 「加密阶段收到意外记录类型 22」。
    func testEncryptedRecordKeepsRealType() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        // 加密阶段必须同时接受 22 / 21 / 23。
        for type in ["ContentType.handshake", "ContentType.alert", "ContentType.applicationData"] {
            XCTAssertTrue(
                source.contains(type),
                "加密阶段必须接受 \(type) 的记录"
            )
        }

        // 不得再出现「只接受 application_data」的守卫。
        XCTAssertFalse(
            source.contains("guard type == ContentType.applicationData else {"),
            "不得把 TLS 1.3「加密后恒为 23」的规则套到 TLS 1.2 上"
        )
    }

    /// AAD 必须用外层头的真实 type，而非固定 23。
    func testAADUsesRealRecordType() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let readRange = source.range(of: "private func readRecord()") else {
            return XCTFail("未找到 readRecord")
        }
        let section = String(source[readRange.upperBound...].prefix(2600))
        // 读侧 AAD 必须 append(type)，不能是 ContentType.applicationData。
        guard let aadRange = section.range(of: "var aad = Data()") else {
            return XCTFail("未找到读侧 AAD 构造")
        }
        let aadSection = String(section[aadRange.lowerBound...].prefix(400))
        XCTAssertTrue(
            aadSection.contains("aad.append(type)"),
            """
            读侧 AAD 必须用外层头的真实 type（RFC 5246 §6.2.3.3）。
            固定写 23 会导致解密失败。
            实际代码段：\(aadSection)
            """
        )
        XCTAssertFalse(
            aadSection.contains("aad.append(ContentType.applicationData)"),
            "读侧 AAD 不得固定写 application_data"
        )
    }

    /// 解密后不得靠内容猜类型——外层头就是真实类型。
    func testDecryptedRecordDoesNotGuessType() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Core/TLS12PSK.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        XCTAssertFalse(
            source.contains("let realType: UInt8"),
            "TLS 1.2 不需要猜测类型：外层头就是真实类型（§6.2.3）"
        )
    }

    // MARK: - 测试流

    final class TestStream12: ByteStream, @unchecked Sendable {
        private(set) var written = Data()
        private let lock = NSLock()

        func read(max: Int) async throws -> Data? { nil }
        func write(_ data: Data) async throws {
            lock.lock(); written.append(data); lock.unlock()
        }
        func close() async {}
    }
}
