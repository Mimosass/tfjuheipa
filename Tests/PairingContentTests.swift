import XCTest
@testable import TFRelay

final class PairingContentTests: XCTestCase {

    private func sampleRecord() -> PairingRecord {
        PairingRecord(
            deviceName: "导入的设备",
            identifier: "ABCD-1234-5678",
            privateKey: Data(repeating: 0x11, count: 32),
            publicKey: Data(repeating: 0x22, count: 32),
            altIrk: Data(repeating: 0x33, count: 16),
            hostAltIRK: nil,
            deviceUDID: "",
            pairedAt: Date(timeIntervalSince1970: 0)
        )
    }

    func testExportThenParseRoundTrip() throws {
        let record = sampleRecord()
        let xml = try PairingContent.exportXML(record)
        let parsed = try PairingContent.parse(xml)

        XCTAssertEqual(parsed.identifier, record.identifier)
        XCTAssertEqual(parsed.privateKey, record.privateKey)
        XCTAssertEqual(parsed.publicKey, record.publicKey)
        XCTAssertEqual(parsed.altIrk, record.altIrk)
        XCTAssertEqual(parsed.hostAltIRK, nil)
    }

    func testExportedXmlIsCanonicalFlatPlist() throws {
        let xml = try PairingContent.exportXML(sampleRecord())
        XCTAssertTrue(xml.hasPrefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"))
        // 只有四个平铺字段，无嵌套 dict。
        XCTAssertEqual(xml.components(separatedBy: "<key>").count - 1, 4)
        for key in ["identifier", "public_key", "private_key", "alt_irk"] {
            XCTAssertTrue(xml.contains("<key>\(key)</key>"))
        }
    }

    func testRejectsBinaryPlist() {
        XCTAssertThrowsError(try PairingContent.parse("bplist00" + String(decoding: Data([0xd3, 0x0c, 0x02, 0x00]), as: UTF8.self)))
    }

    func testRejectsDuplicateField() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>identifier</key><string>A</string>
        <key>identifier</key><string>B</string>
        <key>private_key</key><data>\(Data(repeating: 0, count: 32).base64EncodedString())</data>
        </dict></plist>
        """
        XCTAssertThrowsError(try PairingContent.parse(xml))
    }

    func testRejectsWrongBase64Length() {
        // 私钥必须正好 32 字节。
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>identifier</key><string>A</string>
        <key>public_key</key><data>\(Data(repeating: 0, count: 32).base64EncodedString())</data>
        <key>private_key</key><data>\(Data(repeating: 0, count: 16).base64EncodedString())</data>
        <key>alt_irk</key><data>\(Data(repeating: 0, count: 16).base64EncodedString())</data>
        </dict></plist>
        """
        XCTAssertThrowsError(try PairingContent.parse(xml))
    }

    func testRejectsNonCanonicalBase64() {
        // 解析器会先剥离 \t\n\r 空白，所以用去掉 padding 的形式构造真正
        // 非规范的 base64：解码后重新编码会补回 padding，判定必须拒绝。
        let raw = Data(repeating: 0xAB, count: 32)
        let text = raw.base64EncodedString()
        let nonCanonical = text.replacingOccurrences(of: "=", with: "")
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>identifier</key><string>A</string>
        <key>public_key</key><data>\(text)</data>
        <key>private_key</key><data>\(nonCanonical)</data>
        <key>alt_irk</key><data>\(Data(repeating: 0, count: 16).base64EncodedString())</data>
        </dict></plist>
        """
        XCTAssertThrowsError(try PairingContent.parse(xml))
    }

    func testRejectsOversize() {
        let big = String(repeating: "x", count: PairingContent.maxBytes + 1)
        XCTAssertThrowsError(try PairingContent.parse(big))
    }

    func testRejectsMissingIdentifier() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>private_key</key><data>\(Data(repeating: 0, count: 32).base64EncodedString())</data>
        </dict></plist>
        """
        XCTAssertThrowsError(try PairingContent.parse(xml))
    }

    func testReadSelectedFileRespectsSizeLimit() throws {
        // 用内存文件验证大小限制分支。
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("tf-relay-tests")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let big = dir.appendingPathComponent("big.plist")
        try String(repeating: "x", count: PairingContent.maxBytes + 1).write(to: big, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try PairingContent.readSelectedFile(url: big))
        try? FileManager.default.removeItem(at: dir)
    }
}
