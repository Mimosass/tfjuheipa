import XCTest
@testable import TFRelay

/// 中转地址、账号响应、登录响应三处「入口校验」的行为。
/// 这些校验错了不会崩溃，而是静默放行错误数据，所以必须逐条钉住。
final class ValidationTests: XCTestCase {

    // MARK: 中转地址

    func testAddressAcceptsHttpAndHttps() throws {
        XCTAssertEqual(try RelayAddress("http://tf-relay.test").validated(), "http://tf-relay.test")
        XCTAssertEqual(try RelayAddress("https://relay.example.com").validated(), "https://relay.example.com")
    }

    func testAddressTrimsAndFallsBackToDefault() throws {
        XCTAssertEqual(try RelayAddress("  http://a.test  ").validated(), "http://a.test")
        XCTAssertEqual(try RelayAddress("").validated(), RelayAddress.defaultRoot)
        XCTAssertEqual(try RelayAddress("   ").validated(), RelayAddress.defaultRoot)
    }

    func testAddressRejectsNonHttpScheme() {
        for raw in ["ftp://a.test", "ws://a.test", "file:///tmp", "javascript:alert(1)"] {
            XCTAssertThrowsError(try RelayAddress(raw).validated(), "\(raw) 应当被拒绝")
        }
    }

    func testAddressRejectsCredentialsAndFragment() {
        XCTAssertThrowsError(try RelayAddress("http://user:pass@a.test").validated())
        XCTAssertThrowsError(try RelayAddress("http://a.test#frag").validated())
    }

    func testAddressRejectsHostless() {
        XCTAssertThrowsError(try RelayAddress("http://").validated())
    }

    /// 端口与路径是允许的（源项目只禁凭据与片段）。
    func testAddressAllowsPortAndPath() throws {
        XCTAssertEqual(try RelayAddress("http://a.test:8799/api").validated(), "http://a.test:8799/api")
    }

    // MARK: 账号响应解码

    private func validAccountJSON(overrides: [String: Any] = [:]) -> [String: Any] {
        var base: [String: Any] = [
            "id": "acc-1",
            "appleId": "user@example.com",
            "monogram": "US",
            "state": "ready",
            "appCount": 2,
            "updatedAt": "2026-12-10T08:00:00Z",
            "region": ["code": "US", "name": "美国"],
            "apps": [
                ["id": "app-1", "name": "App One", "version": "1.0", "expirationState": "unexpired"],
                ["id": "app-2", "name": "App Two", "version": "2.0", "expirationState": "expired"]
            ],
            "appCounts": ["unexpired": 1, "expired": 1, "unknown": 0]
        ]
        for (key, value) in overrides {
            if value is NSNull { base.removeValue(forKey: key) } else { base[key] = value }
        }
        return base
    }

    func testDecodeValidAccount() throws {
        let account = try AccountDecoder.decodeAccount(from: validAccountJSON())
        XCTAssertEqual(account.id, "acc-1")
        XCTAssertEqual(account.appleId, "user@example.com")
        XCTAssertEqual(account.state, .ready)
        XCTAssertEqual(account.appCount, 2)
        XCTAssertEqual(account.region?.code, "US")
        XCTAssertEqual(account.groupedApps().count, 2)
    }

    func testDecodeAllowsNullOptionals() throws {
        var json = validAccountJSON()
        json["appleId"] = NSNull()
        json["updatedAt"] = NSNull()
        json["region"] = NSNull()
        json.removeValue(forKey: "appCounts")
        let account = try AccountDecoder.decodeAccount(from: json)
        XCTAssertNil(account.appleId)
        XCTAssertNil(account.updatedAt)
        XCTAssertNil(account.region)
    }

    /// DSID 必须以十进制字符串传输，不能丢 uint64 精度。
    func testDecodeAcceptsLargeDSID() throws {
        var json = validAccountJSON()
        json["dsId"] = "18446744073709551615"
        XCTAssertEqual(try AccountDecoder.decodeAccount(from: json).dsId, "18446744073709551615")
    }

    func testDecodeRejectsMalformedDSID() {
        for bad in ["0", "-1", "abc", "18446744073709551616", "12.5", ""] {
            var json = validAccountJSON()
            json["dsId"] = bad
            XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json), "dsId=\(bad) 应当被拒绝")
        }
    }

    func testDecodeRejectsUnknownState() {
        var json = validAccountJSON()
        json["state"] = "unknown-state"
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeRejectsNegativeAppCount() {
        var json = validAccountJSON()
        json["appCount"] = -1
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    /// apps 数量必须与 appCount 一致，否则卡片数字与展开列表会互相矛盾。
    func testDecodeRejectsAppCountMismatch() {
        var json = validAccountJSON()
        json["appCount"] = 5
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeRejectsDuplicateAppIds() {
        var json = validAccountJSON()
        json["apps"] = [
            ["id": "same", "name": "A", "version": "1", "expirationState": "unexpired"],
            ["id": "same", "name": "B", "version": "2", "expirationState": "expired"]
        ]
        json["appCounts"] = ["unexpired": 1, "expired": 1, "unknown": 0]
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    /// 服务统计与逐项状态必须自洽。
    func testDecodeRejectsInconsistentAppCounts() {
        var json = validAccountJSON()
        json["appCounts"] = ["unexpired": 2, "expired": 0, "unknown": 0]
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeRejectsCountsNotSummingToAppCount() {
        var json = validAccountJSON()
        json["appCounts"] = ["unexpired": 1, "expired": 1, "unknown": 1]
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeRejectsBadUpdatedAt() {
        var json = validAccountJSON()
        json["updatedAt"] = "not-a-date"
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeRejectsIncompleteRegion() {
        for region in [["code": "US"], ["name": "美国"], [:]] {
            var json = validAccountJSON()
            json["region"] = region
            XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
        }
    }

    func testDecodeRejectsMissingRequiredFields() {
        for key in ["id", "monogram", "state", "appCount", "apps"] {
            var json = validAccountJSON()
            json.removeValue(forKey: key)
            XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json), "缺少 \(key) 应当被拒绝")
        }
    }

    func testDecodeRejectsUnknownExpirationState() {
        var json = validAccountJSON()
        json["apps"] = [["id": "app-1", "name": "A", "version": "1", "expirationState": "weird"]]
        json["appCount"] = 1
        json.removeValue(forKey: "appCounts")
        XCTAssertThrowsError(try AccountDecoder.decodeAccount(from: json))
    }

    func testDecodeAccountsRejectsDuplicateAccountIds() {
        let a = validAccountJSON()
        let b = validAccountJSON(overrides: ["appleId": "other@example.com"])
        XCTAssertThrowsError(try AccountDecoder.decodeAccounts(from: [a, b]))
    }

    func testDecodeAccountsRejectsNonArray() {
        XCTAssertThrowsError(try AccountDecoder.decodeAccounts(from: validAccountJSON()))
    }

    // MARK: 登录响应判定

    func testLoginResultSuccess() {
        let result = StoreLoginResult(decoded: [
            "accountInfo": ["appleId": "user@example.com"],
            "dsPersonId": "12345"
        ])
        XCTAssertTrue(result.hasUsername)
        XCTAssertTrue(result.hasDSID)
        XCTAssertFalse(result.verificationRequired)
        XCTAssertFalse(result.rejected)
    }

    func testLoginResultDetectsVerificationRequired() {
        let result = StoreLoginResult(decoded: [
            "customerMessage": "MZFinance.BadLogin.Configurator_message"
        ])
        XCTAssertTrue(result.verificationRequired)
    }

    func testLoginResultDetectsRejectionByFailureType() {
        let result = StoreLoginResult(decoded: ["failureType": "-5000"])
        XCTAssertTrue(result.rejected)
    }

    func testLoginResultTreatsZeroFailureTypeAsNotRejected() {
        for value in ["0", 0] {
            let result = StoreLoginResult(decoded: ["failureType": value])
            XCTAssertFalse(result.rejected, "failureType=\(value) 不应算拒绝")
        }
    }

    func testLoginResultDetectsRejectionByDisallowedFlag() {
        let result = StoreLoginResult(decoded: ["m-allowed": false])
        XCTAssertTrue(result.rejected)
    }

    func testLoginResultDSIDMissing() {
        let result = StoreLoginResult(decoded: ["accountInfo": ["appleId": "u@e.com"]])
        XCTAssertTrue(result.hasUsername)
        XCTAssertFalse(result.hasDSID)
    }

    func testRetryAfterParsesSeconds() {
        XCTAssertEqual(StoreLoginResponse.retryAfter("30"), 30)
        XCTAssertNil(StoreLoginResponse.retryAfter("0"))
        XCTAssertNil(StoreLoginResponse.retryAfter(""))
        XCTAssertNil(StoreLoginResponse.retryAfter("not-a-number"))
    }

    func testRejectionMessagePrefersReadableText() {
        let message = StoreLoginResponse.rejectionMessage([
            "customerMessage": "您的账户已被锁定"
        ])
        XCTAssertEqual(message, "您的账户已被锁定")
    }

    /// MZFinance.* 是内部码，不应直接展示给用户。
    func testRejectionMessageHidesInternalCodes() {
        let message = StoreLoginResponse.rejectionMessage([
            "customerMessage": "MZFinance.SomethingInternal",
            "failureType": "-5000"
        ])
        XCTAssertFalse(message.contains("MZFinance"))
        XCTAssertTrue(message.contains("-5000"))
    }

    func testRejectionMessageStripsControlCharacters() {
        let message = StoreLoginResponse.rejectionMessage([
            "customerMessage": "失败\u{0}原因"
        ])
        XCTAssertFalse(message.contains("\u{0}"))
    }

    // MARK: 登录 plist

    func testLoginPlistEncodesAllTypes() throws {
        let data = try LoginPlist.encode(.dictionary([
            ("createSession", .bool(true)),
            ("credentialSource", .int(2)),
            ("guid", .string("ABC-123")),
            ("passwordSettings", .dictionary([("free", .string("always"))]))
        ]))
        let xml = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(xml.hasPrefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"))
        XCTAssertTrue(xml.contains("<key>createSession</key><true/>"))
        XCTAssertTrue(xml.contains("<key>credentialSource</key><integer>2</integer>"))
        XCTAssertTrue(xml.contains("<key>guid</key><string>ABC-123</string>"))
    }

    func testLoginPlistEscapesSpecialCharacters() throws {
        let xml = String(decoding: try LoginPlist.encode(.dictionary([
            ("password", .string("a<b&c\"d'e"))
        ])), as: UTF8.self)
        XCTAssertTrue(xml.contains("&lt;"))
        XCTAssertTrue(xml.contains("&amp;"))
        XCTAssertTrue(xml.contains("&quot;"))
        XCTAssertTrue(xml.contains("&apos;"))
        XCTAssertFalse(xml.contains("a<b&c"))
    }

    /// 控制字符会让 plist 无效，必须拒绝而不是静默发出。
    func testLoginPlistRejectsControlCharacters() {
        for bad in ["a\u{0}b", "a\u{1}b", "a\u{1f}b"] {
            XCTAssertThrowsError(try LoginPlist.encode(.dictionary([("k", .string(bad))])))
        }
    }

    func testLoginPlistAllowsTabNewlineCarriageReturn() throws {
        XCTAssertNoThrow(try LoginPlist.encode(.dictionary([("k", .string("a\tb\nc\rd"))])))
    }
}
