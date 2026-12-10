import XCTest
@testable import TFRelay

/// 镜像模块的解析入口：只做离线可验证的部分（不触碰设备）。
/// 重点覆盖「上游返回畸形/边界内容时不崩溃、且判定正确」。
final class ImageParsingTests: XCTestCase {

    // MARK: TSS 响应判定

    func testParseTicketSuccess() throws {
        let ticket = Data(repeating: 0x5A, count: 64)
        let body = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>MESSAGE</key><string>SUCCESS</string>
        <key>ApImg4Ticket</key><data>\(ticket.base64EncodedString())</data>
        </dict></plist>
        MESSAGE=SUCCESS&REQUEST=1
        """
        let parsed = try DeveloperImageSigner.parseTicket(statusCode: 200, body: body)
        XCTAssertEqual(parsed, ticket)
    }

    func testParseTicketRejectsNonSuccess() {
        let body = "MESSAGE=ERROR&REQUEST=1"
        XCTAssertThrowsError(try DeveloperImageSigner.parseTicket(statusCode: 200, body: body))
    }

    func testParseTicketRejectsBadStatus() {
        let body = "MESSAGE=SUCCESS"
        XCTAssertThrowsError(try DeveloperImageSigner.parseTicket(statusCode: 500, body: body))
    }

    func testParseTicketRejectsMissingTicket() {
        let body = "MESSAGE=SUCCESS"
        XCTAssertThrowsError(try DeveloperImageSigner.parseTicket(statusCode: 200, body: body))
    }

    /// 多字节字符与 emoji 不应导致越界崩溃。
    func testParseTicketHandlesMultibyteContent() {
        let body = """
        <key>ApImg4Ticket</key><data>QUJD</data>
        设备备注：🔑🔑 测试 中文
        MESSAGE=SUCCESS
        """
        XCTAssertNoThrow(try DeveloperImageSigner.parseTicket(statusCode: 200, body: body))
    }

    func testParseTicketRejectsOversizeTicket() {
        let big = Data(repeating: 0x11, count: 70_000)
        let body = """
        <key>ApImg4Ticket</key><data>\(big.base64EncodedString())</data>
        MESSAGE=SUCCESS
        """
        XCTAssertThrowsError(try DeveloperImageSigner.parseTicket(statusCode: 200, body: body))
    }

    // MARK: ImagePlist 取值

    func testImagePlistStringExtraction() {
        let xml = "<key>Status</key><string>Complete</string>"
        XCTAssertEqual(ImagePlist.string(xml, key: "Status"), "Complete")
        XCTAssertNil(ImagePlist.string(xml, key: "Missing"))
    }

    func testImagePlistStringHandlesWhitespaceAndMultibyte() {
        let xml = "<key>DetailedError</key>  <string>挂载失败：权限不足</string>"
        XCTAssertEqual(ImagePlist.string(xml, key: "DetailedError"), "挂载失败：权限不足")
    }

    func testImagePlistHasTrue() {
        XCTAssertTrue(ImagePlist.hasTrue("<key>EnableServiceSSL</key><true/>", key: "EnableServiceSSL"))
        XCTAssertTrue(ImagePlist.hasTrue("<key>EnableServiceSSL</key><true />", key: "EnableServiceSSL"))
        XCTAssertFalse(ImagePlist.hasTrue("<key>EnableServiceSSL</key><false/>", key: "EnableServiceSSL"))
        XCTAssertFalse(ImagePlist.hasTrue("<key>Other</key><true/>", key: "EnableServiceSSL"))
    }

    /// 越界或空输入不得崩溃。
    func testImagePlistOnDegenerateInput() {
        XCTAssertNil(ImagePlist.string("", key: "Status"))
        XCTAssertNil(ImagePlist.string("<key>Status</key>", key: "Status"))
        XCTAssertFalse(ImagePlist.hasTrue("", key: "X"))
    }

    // MARK: 镜像服务帧

    func testServiceFrameRoundTrip() async throws {
        let plist = try ImagePlist.encode(.dictionary([("Command", .string("QueryNonce"))]))
        let frame = try ImageServiceFrame.encode(plist)
        XCTAssertEqual(frame.count, plist.count + 4)
        let length = try Bytes.readU32BE(frame, 0)
        XCTAssertEqual(Int(length), plist.count)
        XCTAssertEqual(frame.subdata(in: 4 ..< frame.count), plist)
    }

    func testServiceFrameRejectsOversize() {
        let big = Data(repeating: 0x41, count: ImageServiceFrame.maxBody + 1)
        XCTAssertThrowsError(try ImageServiceFrame.encode(big))
    }

    func testServiceFrameDecodeRejectsNonPlist() async {
        // 构造一个长度合法但正文不是 plist 的帧。
        let payload = Data("not-a-plist".utf8)
        var frame = Bytes.u32be(UInt32(payload.count))
        frame.append(payload)
        let reader = BufferedReader(TestByteStream(frame))
        do {
            _ = try await ImageServiceFrame.decode(reader: reader)
            XCTFail("应当拒绝非 plist 正文")
        } catch {
            // 预期抛出。
        }
    }

    func testServiceFrameDecodeRejectsDeviceError() async {
        let payload = Data("<?xml version=\"1.0\"?><plist><dict><key>Error</key><string>denied</string></dict></plist>".utf8)
        var frame = Bytes.u32be(UInt32(payload.count))
        frame.append(payload)
        let reader = BufferedReader(TestByteStream(frame))
        do {
            _ = try await ImageServiceFrame.decode(reader: reader)
            XCTFail("应当拒绝含 Error 的响应")
        } catch {
            // 预期抛出。
        }
    }

    // MARK: Cryptex

    func testCryptexNonceExtraction() throws {
        // blob 结构：2 字节头 + nonce + 4 字节小端长度。
        let nonce = Data(repeating: 0x77, count: 16)
        var blob = Data([0x00, 0x00])
        blob.append(nonce)
        blob.append(Bytes.u32le(UInt32(nonce.count)))
        XCTAssertEqual(try CryptexImage.extractNonce(from: blob), nonce)
    }

    func testCryptexNonceRejectsBadLength() {
        var blob = Data([0x00, 0x00])
        blob.append(Data(repeating: 0x77, count: 16))
        blob.append(Bytes.u32le(999)) // 长度超出可用范围
        XCTAssertThrowsError(try CryptexImage.extractNonce(from: blob))
    }

    func testCryptexNonceRejectsTooShort() {
        XCTAssertThrowsError(try CryptexImage.extractNonce(from: Data([1, 2, 3])))
    }

    func testCryptexRequestBodyContainsIdentityFields() throws {
        let body = try CryptexImage.requestBody(.init(
            chip: 0x1234,
            ecid: 0x5678,
            productionMode: true,
            nonce: Data(repeating: 0x11, count: 16)
        ))
        let xml = String(decoding: body, as: UTF8.self)
        XCTAssertTrue(xml.contains("<key>Cryptex1,ChipID</key>"))
        XCTAssertTrue(xml.contains("<key>Cryptex1,NonceDomain</key>"))
        XCTAssertTrue(xml.contains("<key>Cryptex1,ProductionMode</key><true/>"))
        // GenericDmg 不要求个性化，不应出现在请求里。
        XCTAssertFalse(xml.contains("Cryptex1,GenericDmg"))
        XCTAssertTrue(xml.contains("Cryptex1,GenericTrustCache"))
    }

    func testCryptexTicketPrefersCryptexKey() throws {
        let cryptexTicket = Data(repeating: 0xAA, count: 32)
        let body = """
        <key>Cryptex1,Ticket</key><data>\(cryptexTicket.base64EncodedString())</data>
        <key>ApImg4Ticket</key><data>\(Data(repeating: 0xBB, count: 32).base64EncodedString())</data>
        MESSAGE=SUCCESS
        """
        XCTAssertEqual(try CryptexImage.parseTicket(statusCode: 200, body: body), cryptexTicket)
    }

    func testCryptexTicketFallsBackToApImg4Ticket() throws {
        let ticket = Data(repeating: 0xBB, count: 32)
        let body = """
        <key>ApImg4Ticket</key><data>\(ticket.base64EncodedString())</data>
        MESSAGE=SUCCESS
        """
        XCTAssertEqual(try CryptexImage.parseTicket(statusCode: 200, body: body), ticket)
    }

    // MARK: 清单常量

    func testImageDigestsAreSha384Hex() {
        for asset in DeveloperImage.assets {
            XCTAssertEqual(asset.digest.count, 96, "\(asset.name) 摘要应为 SHA-384 十六进制")
            XCTAssertTrue(asset.digest.allSatisfy(\.isHexDigit))
            XCTAssertGreaterThan(asset.size, 0)
        }
    }

    func testCryptexAssetsHaveDistinctDigests() {
        let digests = Set(CryptexImage.assets.map(\.digest))
        XCTAssertEqual(digests.count, CryptexImage.assets.count, "Cryptex 资源摘要不应重复")
        for asset in CryptexImage.assets {
            XCTAssertEqual(asset.digest.count, 96)
        }
    }

    func testSupportsImageUsesManifestPairs() {
        // 清单里存在的组合。
        XCTAssertTrue(DeveloperImage.supports(board: 12, chip: 32784))
        XCTAssertTrue(DeveloperImage.supports(board: 144, chip: 65025))
        // 不在清单里的组合必须拒绝。
        XCTAssertFalse(DeveloperImage.supports(board: 1, chip: 1))
        XCTAssertFalse(DeveloperImage.supports(board: 99999, chip: 99999))
    }
}

// MARK: - 测试用字节流

/// 只提供一段固定数据、读完即结束的字节流。
final class TestByteStream: ByteStream, @unchecked Sendable {
    private var remaining: Data

    init(_ data: Data) {
        remaining = data
    }

    func read(max: Int) async throws -> Data? {
        guard !remaining.isEmpty else { return nil }
        let take = min(max, remaining.count)
        let out = remaining.prefix(take)
        remaining.removeFirst(take)
        return Data(out)
    }

    func write(_ data: Data) async throws {}

    func close() async {}
}
