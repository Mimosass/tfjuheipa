import XCTest
@testable import TFRelay

/// 外部 PSK identity 的测试。
///
/// RFC 8446 §4.2.11：`opaque identity<1..2^16-1>` —— 下限 1 字节。
/// 真机实测：此前发空 identity，对端解析到非法长度直接回 protocol_version(70)。
/// ClientHello 的结构、扩展顺序、长度自洽都已用独立解析器核验无误，
/// 唯独 identity 长度越界。
final class PSKIdentityTests: XCTestCase {

    private func record(deviceUDID: String, identifier: String = "ID-1") -> PairingRecord {
        PairingRecord(
            deviceName: "设备",
            identifier: identifier,
            privateKey: Data(repeating: 0x11, count: 32),
            publicKey: Data(repeating: 0x22, count: 32),
            altIrk: Data(repeating: 0x33, count: 16),
            hostAltIRK: nil,
            deviceUDID: deviceUDID,
            pairedAt: Date(timeIntervalSince1970: 0)
        )
    }

    /// identity 绝不能为空——空标签必然被对端拒绝。
    func testIdentityIsNeverEmpty() {
        for udid in ["00008140-0014356838A2201C", "ABC", "x"] {
            let identity = RSDPSKIdentity.value(for: record(deviceUDID: udid))
            XCTAssertGreaterThanOrEqual(
                identity.count, 1,
                "RFC 8446 §4.2.11 要求 identity<1..2^16-1>，UDID=\(udid)"
            )
            XCTAssertLessThanOrEqual(identity.count, 0xFFFF)
        }
    }

    /// 优先用设备 UDID。
    func testPrefersDeviceUDID() {
        let identity = RSDPSKIdentity.value(for: record(deviceUDID: "00008140-0014356838A2201C"))
        XCTAssertEqual(String(decoding: identity, as: UTF8.self), "00008140-0014356838A2201C")
    }

    /// UDID 缺失或只有空白时回退到 identifier。
    func testFallsBackToIdentifier() {
        for udid in ["", "   ", "\n"] {
            let identity = RSDPSKIdentity.value(for: record(deviceUDID: udid, identifier: "FALLBACK"))
            XCTAssertEqual(String(decoding: identity, as: UTF8.self), "FALLBACK")
            XCTAssertGreaterThanOrEqual(identity.count, 1)
        }
    }

    /// 两者都缺失时仍必须满足下限，不能发空标签。
    func testNeverEmitsEmptyIdentity() {
        let identity = RSDPSKIdentity.value(for: record(deviceUDID: "  ", identifier: "  "))
        XCTAssertGreaterThanOrEqual(
            identity.count, 1,
            "两者都空时也必须至少 1 字节，否则对端直接拒绝"
        )
    }

    /// 诊断文案必须能看出当前标签，TLS 失败时用户回传即可定位。
    func testDescriptionRevealsIdentity() {
        let identity = RSDPSKIdentity.value(for: record(deviceUDID: "00008140-0014356838A2201C"))
        let text = RSDPSKIdentity.description(identity)
        XCTAssertTrue(text.contains("25"), "应写出字节数，实际：\(text)")
        XCTAssertTrue(text.contains("00008140"), "应写出标签内容，实际：\(text)")

        let empty = RSDPSKIdentity.description(Data())
        XCTAssertTrue(empty.contains("违反"), "空标签应明确标出违规，实际：\(empty)")
    }

    /// 写入 ClientHello 的 identity 长度必须落在规范区间内。
    func testIdentityLengthWithinSpecBounds() {
        // 极端长 UDID 也不能超 65535。
        let long = String(repeating: "A", count: 300)
        let identity = RSDPSKIdentity.value(for: record(deviceUDID: long))
        XCTAssertEqual(identity.count, 300)
        XCTAssertLessThanOrEqual(identity.count, 0xFFFF)
    }
}
