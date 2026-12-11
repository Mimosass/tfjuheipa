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
        // 六个平铺字段，无嵌套 dict。
        // device_name / device_udid 是真机 pairing 文件里带的键（issue #29）：
        // 导出必须带上它们，否则重新导入会丢失设备名与 UDID。
        XCTAssertEqual(xml.components(separatedBy: "<key>").count - 1, 6)
        for key in ["identifier", "public_key", "private_key", "alt_irk", "device_name", "device_udid"] {
            XCTAssertTrue(xml.contains("<key>\(key)</key>"), "导出缺少 \(key)")
        }
        // 平铺：整个文档只有一个 <dict>，字段都是 string/data。
        XCTAssertEqual(xml.components(separatedBy: "<dict>").count - 1, 1, "只能有一个 dict")
        XCTAssertEqual(xml.components(separatedBy: "<array>").count - 1, 0, "不能有 array")
    }

    /// 真机 pairing 文件的字段必须原样读出（issue #29）。
    func testParsesDeviceNameAndUDID() throws {
        let record = PairingRecord(
            deviceName: "HUAWEI Mate 90 Pro Max",
            identifier: "116E4EB6-8209-4510-954D-989C4FDF8F0D",
            privateKey: Data(repeating: 0x11, count: 32),
            publicKey: Data(repeating: 0x22, count: 32),
            altIrk: Data(repeating: 0x33, count: 16),
            hostAltIRK: nil,
            deviceUDID: "00008140-0014356838A2201C",
            pairedAt: Date(timeIntervalSince1970: 0)
        )
        let parsed = try PairingContent.parse(PairingContent.exportXML(record))
        XCTAssertEqual(parsed.deviceName, "HUAWEI Mate 90 Pro Max", "设备名必须原样保留")
        XCTAssertEqual(parsed.deviceUDID, "00008140-0014356838A2201C", "UDID 必须原样保留")
    }

    /// 旧格式（无 device_name / device_udid）仍需可用，并回退到默认名。
    func testParsesLegacyFormatWithoutDeviceFields() throws {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>identifier</key><string>LEGACY-ID</string>
        <key>public_key</key><data>\(Data(repeating: 0x22, count: 32).base64EncodedString())</data>
        <key>private_key</key><data>\(Data(repeating: 0x11, count: 32).base64EncodedString())</data>
        <key>alt_irk</key><data>\(Data(repeating: 0x33, count: 16).base64EncodedString())</data>
        </dict></plist>
        """
        let parsed = try PairingContent.parse(xml)
        XCTAssertEqual(parsed.deviceName, "导入的设备", "缺字段时应回退默认名")
        XCTAssertEqual(parsed.deviceUDID, "", "缺字段时 UDID 为空")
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
