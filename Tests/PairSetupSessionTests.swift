import Network
import XCTest
@testable import TFRelay

/// 无码配对服务端的离线测试。
///
/// `pairThisDevice` 的握手需要对端（设备）配合，这里只钉住**入口校验与常量**：
/// PIN 规则一旦错了，设备端会直接拒绝整个配对，且失败信息在真机上很难定位。
final class PairSetupSessionTests: XCTestCase {

    private func host() throws -> PairingHostIdentity {
        try PairingHostIdentity.create()
    }

    // MARK: - 常量

    func testServiceTypeMatchesBonjourDeclaration() {
        // 必须与 Info.plist 的 NSBonjourServices 声明一致，否则设备扫不到。
        XCTAssertEqual(pairingServiceType, "_remotepairing-pairable-host._tcp")
    }

    func testPinlessPINIsSixZeroes() {
        XCTAssertEqual(pairingPinlessPIN, "000000")
        XCTAssertEqual(pairingPinlessPIN.count, 6)
    }

    func testTimeoutsAreReasonable() {
        XCTAssertEqual(PairSetupRunner.waitingTimeout, 180, "等待配对 3 分钟")
        XCTAssertEqual(PairSetupRunner.handshakeTimeout, 90, "握手 90 秒")
        XCTAssertLessThan(
            PairSetupRunner.handshakeTimeout,
            PairSetupRunner.waitingTimeout,
            "握手期限必须短于等待期限"
        )
    }

    // MARK: - 主机身份

    func testCreateProducesCorrectMaterialLengths() throws {
        let identity = try host()
        XCTAssertEqual(identity.privateKey.count, 32, "Ed25519 私钥种子")
        XCTAssertEqual(identity.publicKey.count, 32, "Ed25519 公钥")
        XCTAssertEqual(identity.hostAltIRK.count, 16, "alt IRK")
        XCTAssertFalse(identity.identifier.isEmpty, "广播用的标识不能为空")
    }

    func testEachCreateProducesDistinctMaterial() throws {
        let first = try host()
        let second = try host()
        XCTAssertNotEqual(first.privateKey, second.privateKey)
        XCTAssertNotEqual(first.publicKey, second.publicKey)
        XCTAssertNotEqual(first.hostAltIRK, second.hostAltIRK)
    }

    /// 公钥必须与私钥种子对应，否则设备侧 pair-verify 会失败。
    func testPublicKeyDerivesFromPrivateSeed() throws {
        let identity = try host()
        XCTAssertEqual(
            try RSDCrypto.ed25519PublicKey(seed: identity.privateKey),
            identity.publicKey
        )
    }

    func testPublicKeyIsVerifiable() throws {
        let identity = try host()
        let message = Data("pair-setup".utf8)
        let signature = try RSDCrypto.ed25519Sign(seed: identity.privateKey, message: message)
        XCTAssertTrue(
            RSDCrypto.ed25519Verify(publicKey: identity.publicKey, message: message, signature: signature)
        )
    }

    // MARK: - PIN 入口校验

    private func attempt(pin: String, pinless: Bool = true) async -> Error? {
        do {
            _ = try await PairSetupRunner.pairThisDevice(
                host: try host(),
                pin: pin,
                pinless: pinless,
                shouldStop: { true } // 立即要求停止：只验证入口，不真的等待配对
            )
            return nil
        } catch {
            return error
        }
    }

    /// 非法 PIN 必须在起监听之前就拒绝：起监听会占用端口并广播，
    /// 无效的 PIN 会让设备连上来后握手失败。
    func testRejectsInvalidPIN() async {
        for pin in ["", "12345", "1234567", "12345a", "abcdef", "１２３４５６", "12 345"] {
            let error = await attempt(pin: pin)
            XCTAssertNotNil(error, "PIN=\(pin.debugDescription) 应当被拒绝")
            guard let error = error as? PairSetupError else {
                return XCTFail("应当是 PairSetupError，实际 \(String(describing: error))")
            }
            guard case .invalidMessage = error else {
                return XCTFail("应当是 invalidMessage，实际 \(error)")
            }
        }
    }

    /// 免输码模式下 PIN 必须正好是约定的全零，否则设备会按输码流程处理。
    func testRejectsNonZeroPINWhenPinless() async {
        for pin in ["123456", "111111", "000001"] {
            let error = await attempt(pin: pin, pinless: true)
            XCTAssertNotNil(error, "免输码模式下 PIN=\(pin) 应当被拒绝")
        }
    }

    /// 输码模式允许任意六位数字。
    func testAcceptsSixDigitPINWhenNotPinless() async {
        for pin in ["123456", "000000", "999999"] {
            let error = await attempt(pin: pin, pinless: false)
            // 入口校验通过后应当走到「被取消」而不是「非法 PIN」。
            if let error = error as? PairSetupError, case .invalidMessage = error {
                XCTFail("输码模式下 PIN=\(pin) 不应被判非法")
            }
        }
    }

    /// 免输码 + 全零 PIN 是合法组合，入口校验必须放行。
    func testAcceptsPinlessZeroPIN() async {
        let error = await attempt(pin: pairingPinlessPIN, pinless: true)
        if let error = error as? PairSetupError, case .invalidMessage = error {
            XCTFail("免输码全零 PIN 不应被判非法")
        }
    }

    /// shouldStop 立即为真时不得真的等待配对。
    func testImmediateStopDoesNotWait() async {
        let started = Date()
        _ = await attempt(pin: pairingPinlessPIN, pinless: true)
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            5,
            "已要求停止时不应等待 180 秒"
        )
    }

    // MARK: - Bonjour TXT 记录

    func testPairingTXTContainsIdentifierAndAuthTag() throws {
        let identity = try host()
        let txt = try BonjourTXT.pairing(identifier: identity.identifier, hostAltIRK: identity.hostAltIRK)
        XCTAssertFalse(txt.isEmpty)

        func field(_ name: String) -> String? { txt.first { $0.0 == name }?.1 }

        // 设备靠 identifier 区分多台主机，靠 authTag 验证广播真伪。
        XCTAssertEqual(field("identifier"), identity.identifier)
        XCTAssertNotNil(field("authTag"), "必须带 authTag")
        XCTAssertNotNil(field("ver"), "必须带协议版本")
        XCTAssertNotNil(field("minVer"))
    }

    /// authTag 必须与 identifier 绑定：相同 IRK 不同标识应得到不同标签。
    func testPairingTXTAuthTagBindsIdentifier() throws {
        let irk = Data(repeating: 0x33, count: 16)
        let first = try BonjourTXT.pairing(identifier: "HOST-A", hostAltIRK: irk)
        let second = try BonjourTXT.pairing(identifier: "HOST-B", hostAltIRK: irk)
        func tag(_ pairs: [(String, String)]) -> String? { pairs.first { $0.0 == "authTag" }?.1 }
        XCTAssertNotNil(tag(first))
        XCTAssertNotEqual(tag(first), tag(second))
    }

    /// 编码格式：每项是「1 字节长度 + key=value」，设备按此解析。
    func testBonjourEncodeUsesLengthPrefixedEntries() throws {
        let txt: [(String, String)] = [("k", "v"), ("ab", "cd")]
        let encoded = BonjourTXT.encode(txt)
        XCTAssertEqual(Array(encoded), [3, 107, 61, 118, 5, 97, 98, 61, 99, 100])
    }

    /// 单项超过 255 字节必须跳过，否则会破坏长度前缀格式。
    func testBonjourEncodeSkipsOversizeEntry() {
        let huge = String(repeating: "x", count: 300)
        let encoded = BonjourTXT.encode([("k", huge), ("ok", "v")])
        XCTAssertEqual(Array(encoded), [4, 111, 107, 61, 118], "超长项应被跳过")
    }

    /// 标识不同则 TXT 必须不同：否则两台主机会互相冒充。
    func testPairingTXTDiffersByIdentifier() throws {
        let irk = Data(repeating: 0x22, count: 16)
        let first = try BonjourTXT.pairing(identifier: "HOST-A", hostAltIRK: irk)
        let second = try BonjourTXT.pairing(identifier: "HOST-B", hostAltIRK: irk)
        XCTAssertNotEqual(
            BonjourTXT.encode(first),
            BonjourTXT.encode(second)
        )
    }

    func testPairingTXTRejectsBadIRKLength() {
        for length in [0, 8, 15, 17, 32] {
            XCTAssertThrowsError(
                try BonjourTXT.pairing(identifier: "HOST", hostAltIRK: Data(repeating: 0, count: length)),
                "alt IRK 长度 \(length) 应当被拒绝"
            )
        }
    }
}

