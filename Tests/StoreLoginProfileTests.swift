import XCTest
@testable import TFRelay

/// 登录链的固定配置与响应判定的离线测试。
///
/// 这些常量必须与源项目一致：UA 或端点不对，Apple 会直接拒绝登录，
/// 而且错误信息不会提示是哪个字段错了。
final class StoreLoginProfileTests: XCTestCase {

    // MARK: - 端点

    func testLoginEndpointIsAppleNativeAuth() {
        XCTAssertEqual(
            StoreLoginProfile.endpoint.absoluteString,
            "https://auth.itunes.apple.com/auth/v1/native"
        )
        XCTAssertEqual(StoreLoginProfile.endpoint.scheme, "https", "登录端点必须走 TLS")
    }

    // MARK: - 请求头

    func testHeadersAreComplete() {
        let headers = StoreLoginProfile.headers
        for key in [
            "User-Agent", "X-Apple-Client-Application", "X-Apple-Product-Type",
            "Accept-Language", "X-Apple-Tz", "Accept", "Content-Type"
        ] {
            XCTAssertNotNil(headers[key], "缺少请求头 \(key)")
            XCTAssertFalse(headers[key]?.isEmpty ?? true, "请求头 \(key) 不能为空")
        }
    }

    /// 登录用 TestFlight 的 UA：Apple 按 UA 区分客户端，改错会被拒。
    func testHeadersUseTestFlightIdentity() {
        let headers = StoreLoginProfile.headers
        XCTAssertEqual(headers["X-Apple-Client-Application"], "com.apple.TestFlight")
        XCTAssertTrue(
            headers["User-Agent"]?.contains("com.apple.TestFlight/4.4.0") ?? false,
            "UA 应标识 TestFlight 4.4.0，实际：\(headers["User-Agent"] ?? "nil")"
        )
    }

    func testContentTypeIsApplePlist() {
        XCTAssertEqual(StoreLoginProfile.headers["Content-Type"], "application/x-apple-plist")
    }

    /// 登录与 TF 使用各自对应的 UA，不能混用。
    func testLoginAndDeviceUserAgentsDiffer() {
        let loginUA = StoreLoginProfile.headers["User-Agent"] ?? ""
        let deviceUA = StoreLoginProfile.device.headers["User-Agent"] ?? ""
        XCTAssertNotEqual(loginUA, deviceUA, "登录 UA 与设备 UA 必须分开")
        XCTAssertTrue(loginUA.contains("TestFlight"))
        XCTAssertTrue(deviceUA.contains("Oasis"), "设备 UA 走 Oasis")
    }

    // MARK: - 设备配置

    func testDeviceIdentityMatchesHeaders() {
        let device = StoreLoginProfile.device
        XCTAssertEqual(device.deviceModel, "Mac16,12")
        XCTAssertEqual(device.deviceName, "TestFlight Relay")
        XCTAssertEqual(device.headers["X-Apple-Device-Model"], device.deviceModel)
    }

    /// 登录设备与请求头的产品型号必须一致，否则 Apple 侧校验不过。
    func testProductTypeMatchesDeviceModel() {
        XCTAssertEqual(
            StoreLoginProfile.headers["X-Apple-Product-Type"],
            StoreLoginProfile.device.deviceModel
        )
    }

    func testDeviceHeadersAreComplete() {
        let headers = StoreLoginProfile.device.headers
        for key in ["User-Agent", "Accept-Language", "X-Apple-Device-Model"] {
            XCTAssertNotNil(headers[key], "设备头缺少 \(key)")
        }
    }

    // MARK: - SAP 白名单（安全边界）

    /// SAP 签名只允许两个固定端点——放宽会让页面里的脚本向任意地址发请求。
    func testSAPSetupURLsAreExactlyTwo() {
        XCTAssertEqual(StoreLoginProfile.sapSetupURLs.count, 2)
        XCTAssertTrue(StoreLoginProfile.sapSetupURLs.contains("https://s.mzstatic.com/sap/setupCert.plist"))
        XCTAssertTrue(StoreLoginProfile.sapSetupURLs.contains("https://fpinit.itunes.apple.com/v1/signSapSetup"))
    }

    func testSAPSetupURLsAreAllHTTPS() {
        for url in StoreLoginProfile.sapSetupURLs {
            XCTAssertTrue(url.hasPrefix("https://"), "\(url) 必须走 TLS")
        }
    }

    /// 任意其它地址都不在白名单内。
    func testSAPSetupURLsRejectOthers() {
        let rejected = [
            "https://evil.example.com/sap",
            "http://s.mzstatic.com/sap/setupCert.plist",   // 降级到 http
            "https://s.mzstatic.com/sap/setupCert.plist?x=1", // 带查询串
            "https://s.mzstatic.com/other.plist",
            ""
        ]
        for url in rejected {
            XCTAssertFalse(
                StoreLoginProfile.sapSetupURLs.contains(url),
                "\(url) 不应在白名单内"
            )
        }
    }

    // MARK: - 响应判定

    private func result(_ decoded: [String: Any]) -> StoreLoginResult {
        StoreLoginResult(decoded: decoded)
    }

    /// 补码判定：MZFinance.BadLogin.Configurator_message 是「需要验证码」的信号。
    func testVerificationRequiredSignal() {
        XCTAssertTrue(result(["customerMessage": "MZFinance.BadLogin.Configurator_message"]).verificationRequired)
        XCTAssertFalse(result(["customerMessage": "其他消息"]).verificationRequired)
        XCTAssertFalse(result([:]).verificationRequired)
    }

    /// 拒绝判定：failureType 非零、或 m-allowed 为 false。
    func testRejectionSignals() {
        XCTAssertTrue(result(["failureType": "-5000"]).rejected)
        XCTAssertTrue(result(["m-allowed": false]).rejected)
        XCTAssertFalse(result(["failureType": "0"]).rejected, "零值不算拒绝")
        XCTAssertFalse(result(["failureType": 0]).rejected)
        XCTAssertFalse(result(["m-allowed": true]).rejected)
        XCTAssertFalse(result([:]).rejected)
    }

    func testUsernameAndDSIDDetection() {
        let success = result([
            "accountInfo": ["appleId": "user@example.com"],
            "dsPersonId": "12345"
        ])
        XCTAssertTrue(success.hasUsername)
        XCTAssertTrue(success.hasDSID)

        XCTAssertFalse(result([:]).hasUsername)
        XCTAssertFalse(result([:]).hasDSID)
        XCTAssertTrue(result(["accountInfo": ["appleId": "a@b.c"]]).hasUsername)
        XCTAssertFalse(result(["dsPersonId": ""]).hasDSID, "空 DSID 不算有效")
    }

    // MARK: - retry-after

    func testRetryAfterParsing() {
        XCTAssertEqual(StoreLoginResponse.retryAfter("30"), 30)
        XCTAssertEqual(StoreLoginResponse.retryAfter("1"), 1)
        XCTAssertNil(StoreLoginResponse.retryAfter("0"), "零秒不算限速")
        XCTAssertNil(StoreLoginResponse.retryAfter(""))
        XCTAssertNil(StoreLoginResponse.retryAfter("abc"))
        XCTAssertNil(StoreLoginResponse.retryAfter("-5"), "负数不合法")
    }

    // MARK: - 拒绝文案

    /// 内部码不能直接展示给用户。
    func testRejectionMessageHidesInternalCodes() {
        let message = StoreLoginResponse.rejectionMessage([
            "customerMessage": "MZFinance.SomethingInternal",
            "failureType": "-5000"
        ])
        XCTAssertFalse(message.contains("MZFinance"), "内部码不应展示")
        XCTAssertTrue(message.contains("-5000"), "应保留 failureType 便于排查")
    }

    func testRejectionMessagePrefersReadableText() {
        XCTAssertEqual(
            StoreLoginResponse.rejectionMessage(["customerMessage": "您的账户已被锁定"]),
            "您的账户已被锁定"
        )
    }

    func testRejectionMessageStripsControlCharacters() {
        let message = StoreLoginResponse.rejectionMessage([
            "customerMessage": "失败\u{0}原因"
        ])
        XCTAssertFalse(message.contains("\u{0}"))
    }

    func testRejectionMessageWithoutFieldsStillReadable() {
        let message = StoreLoginResponse.rejectionMessage([:])
        XCTAssertFalse(message.isEmpty, "无字段时也必须给出可读说明")
    }

    // MARK: - StoreResponse

    func testStoreResponseHoldsAllFields() {
        let response = StoreResponse(
            status: 200,
            headers: ["Content-Type": "application/json"],
            cookies: [(name: "myacinfo", value: "v", domain: "apple.com", path: "/", expires: nil)],
            bodyBase64: "eyJhIjoxfQ=="
        )
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(response.headers["Content-Type"], "application/json")
        XCTAssertEqual(response.cookies.count, 1)
        XCTAssertEqual(response.cookies.first?.name, "myacinfo")
        XCTAssertEqual(Data(base64Encoded: response.bodyBase64), Data("{\"a\":1}".utf8))
    }

    // MARK: - 登录 plist 编码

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
        for entity in ["&lt;", "&amp;", "&quot;", "&apos;"] {
            XCTAssertTrue(xml.contains(entity), "应转义出 \(entity)")
        }
        XCTAssertFalse(xml.contains("a<b&c"), "原始特殊字符不应出现")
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

    func testLoginPlistErrorHasReadableDescription() {
        XCTAssertFalse((LoginPlistError.invalidCharacter.errorDescription ?? "").isEmpty)
    }
}
