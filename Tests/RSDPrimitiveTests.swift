import XCTest
@testable import TFRelay

final class RSDPrimitiveTests: XCTestCase {

    // MARK: TLV8

    func testTLV8RoundTrip() throws {
        let entries = [
            TLV8Entry(type: TLV8Type.state, data: Data([0x01])),
            TLV8Entry(type: TLV8Type.publicKey, data: Data(repeating: 0xAB, count: 32)),
            TLV8Entry(type: TLV8Type.errorResponse, data: Data([0x07])),
        ]
        let encoded = TLV8.encode(entries)
        let decoded = try TLV8.decode(encoded)
        XCTAssertEqual(decoded[TLV8Type.state], Data([0x01]))
        XCTAssertEqual(decoded[TLV8Type.publicKey], Data(repeating: 0xAB, count: 32))
        XCTAssertEqual(decoded[TLV8Type.errorResponse], Data([0x07]))
    }

    func testTLV8SplitsLongEntries() throws {
        // 超过 255 字节的项必须拆成多条同类型项，解码后合并回完整数据。
        let long = Data(repeating: 0x42, count: 600)
        let encoded = TLV8.encode([TLV8Entry(type: TLV8Type.encryptedData, data: long)])
        XCTAssertEqual(try TLV8.decode(encoded)[TLV8Type.encryptedData], long)
    }

    func testTLV8RejectsTruncated() {
        XCTAssertThrowsError(try TLV8.decode(Data([0x00, 0x05, 0x01])))
    }

    func testTLV8StrictRejectsDuplicateNonAdjacent() {
        // strictDecode 允许相邻分片，不允许非相邻重复字段。
        let bad = TLV8.encode([
            TLV8Entry(type: TLV8Type.state, data: Data([1])),
            TLV8Entry(type: TLV8Type.identifier, data: Data([2])),
            TLV8Entry(type: TLV8Type.state, data: Data([3])),
        ])
        XCTAssertThrowsError(try TLV8.strictDecode(bad))
    }

    /// 切片（startIndex != 0）必须能正常编码。
    ///
    /// 这是真机崩溃的回归测试（崩溃日志：TLV8.encode → Data.subdata(in:) 越界）：
    /// validatePairing 把 TLV8.decode 切出来的设备公钥切片传回 encode，
    /// 而 encode 用裸偏移访问，在切片上越界。
    func testTLV8EncodesSlicedData() throws {
        // 构造一个 startIndex 不为 0 的切片。
        let padded = Data(repeating: 0xFF, count: 8) + Data(repeating: 0x42, count: 32)
        let slice = padded[padded.startIndex + 8 ..< padded.startIndex + 40]
        XCTAssertNotEqual(slice.startIndex, 0, "前置条件：必须是切片")

        let encoded = TLV8.encode([TLV8Entry(type: TLV8Type.publicKey, data: slice)])
        XCTAssertEqual(try TLV8.decode(encoded)[TLV8Type.publicKey], Data(repeating: 0x42, count: 32))
    }

    /// 切片 + 超过 255 字节（触发分块循环）也必须正确。
    func testTLV8EncodesLongSlicedData() throws {
        let payload = Data(repeating: 0xAB, count: 600)
        let padded = Data(repeating: 0x00, count: 5) + payload
        let slice = padded[padded.startIndex + 5 ..< padded.startIndex + 605]
        XCTAssertNotEqual(slice.startIndex, 0)

        let encoded = TLV8.encode([TLV8Entry(type: TLV8Type.encryptedData, data: slice)])
        XCTAssertEqual(try TLV8.decode(encoded)[TLV8Type.encryptedData], payload)
    }

    func testTLV8ErrorHelpers() throws {
        let errorTLV = TLV8.encode([TLV8Entry(type: TLV8Type.errorResponse, data: Data([0x09]))])
        let map = try TLV8.decode(errorTLV)
        XCTAssertTrue(TLV8.hasError(map))
        XCTAssertEqual(TLV8.errorCode(map), 9)
        XCTAssertNil(TLV8.errorCode(try TLV8.decode(TLV8.encode([TLV8Entry(type: TLV8Type.state, data: Data([1]))]))))
    }

    // MARK: OPACK

    func testOpackRoundTripAllTypes() throws {
        let value: OpackValue = .dictionary([
            ("bool", .bool(true)),
            ("int", .int(42)),
            ("big", .int(1 << 40)),
            ("text", .string("配对")),
            ("blob", .data(Data(repeating: 0x11, count: 7))),
            ("list", .array([.int(1), .string("a"), .bool(false)])),
        ])
        XCTAssertEqual(try OPACK.decode(try OPACK.encode(value)), value)
    }

    func testOpackLongStringUsesExtendedLength() throws {
        let text = String(repeating: "x", count: 300)
        XCTAssertEqual(try OPACK.decode(try OPACK.encode(.string(text))), .string(text))
    }

    func testOpackRejectsTrailingBytes() {
        XCTAssertThrowsError(try OPACK.decode(Data([0x09, 0x30, 0x00])))
    }

    // MARK: Bonjour authTag

    func testAuthTagIsDeterministicAndSixBytes() throws {
        let irk = Data(repeating: 0x5A, count: 16)
        let a = try BonjourAuthTag.make(altIRK: irk, identifier: "TEST-RELAY")
        let b = try BonjourAuthTag.make(altIRK: irk, identifier: "TEST-RELAY")
        XCTAssertEqual(a, b)
        XCTAssertEqual(a.count, 6)
        // 标识不同则标签必须不同（否则设备侧无法区分广播）。
        XCTAssertNotEqual(a, try BonjourAuthTag.make(altIRK: irk, identifier: "OTHER"))
    }

    func testAuthTagRejectsBadIrk() {
        XCTAssertThrowsError(try BonjourAuthTag.make(altIRK: Data(repeating: 0, count: 8), identifier: "X"))
    }

    // MARK: TXU 编解码

    func testBytesBigEndian() throws {
        XCTAssertEqual(Bytes.u32be(0x01020304), Data([0x01, 0x02, 0x03, 0x04]))
        XCTAssertEqual(try Bytes.readU32BE(Bytes.u32be(0x01020304), 0), 0x01020304)
        XCTAssertEqual(Bytes.u16be(0x1234), Data([0x12, 0x34]))
    }
}
