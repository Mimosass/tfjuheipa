import XCTest
@testable import TFRelay

/// Cryptex XPC 响应解包、登录提交状态与运行取消标志的离线测试。
///
/// `unwrap` 是设备错误的唯一出口：它决定一个响应该被当成成功、
/// 哪种错误、还是格式错误。判定错了会静默吞掉设备错误。
final class CryptexAndLoginStateTests: XCTestCase {

    // MARK: - Cryptex 响应解包

    func testUnwrapReturnsArgv() throws {
        let value = XpcValue.dictionary([
            ("error", .int64(0)),
            ("argv", .dictionary([("result", .string("ok"))]))
        ])
        let argv = try CryptexRemote.unwrap("install", value)
        XCTAssertEqual(argv, .dictionary([("result", .string("ok"))]))
    }

    /// error 为 0（或 null）不算失败——设备用零值表示成功。
    func testUnwrapTreatsZeroAndNullErrorAsSuccess() throws {
        for zero in [XpcValue.int64(0), XpcValue.uint64(XpcUInt64(0)), XpcValue.null] {
            let value = XpcValue.dictionary([
                ("error", zero),
                ("argv", .dictionary([]))
            ])
            XCTAssertNoThrow(try CryptexRemote.unwrap("install", value), "error=\(zero) 不应算失败")
        }
    }

    func testUnwrapRejectsNonZeroError() {
        for failing in [XpcValue.int64(-1), XpcValue.int64(1), XpcValue.uint64(XpcUInt64(7))] {
            let value = XpcValue.dictionary([("error", failing), ("argv", .dictionary([]))])
            do {
                _ = try CryptexRemote.unwrap("install", value)
                XCTFail("error=\(failing) 应当算失败")
            } catch let error as CryptexRemoteError {
                guard case .routineFailed(let routine, _) = error else {
                    return XCTFail("应当是 routineFailed，实际 \(error)")
                }
                XCTAssertEqual(routine, "install")
            } catch {
                XCTFail("意外错误：\(error)")
            }
        }
    }

    /// cferr 优先于 error，且必须带上 domain 与 code 便于定位。
    func testUnwrapSurfacesCferrWithDomainAndCode() {
        let value = XpcValue.dictionary([
            ("cferr", .dictionary([
                ("cferr_domain", .string("NSPOSIXErrorDomain")),
                ("cferr_code", .int64(2))
            ]))
        ])
        do {
            _ = try CryptexRemote.unwrap("query", value)
            XCTFail("cferr 应当算失败")
        } catch let error as CryptexRemoteError {
            guard case .routineFailed(_, let detail) = error else {
                return XCTFail("应当是 routineFailed，实际 \(error)")
            }
            XCTAssertTrue(detail.contains("NSPOSIXErrorDomain"), "应带 domain，实际：\(detail)")
            XCTAssertTrue(detail.contains("2"), "应带 code，实际：\(detail)")
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    func testUnwrapCferrTakesPrecedenceOverArgv() {
        // 即使带了 argv，cferr 也必须让调用失败。
        let value = XpcValue.dictionary([
            ("cferr", .dictionary([("cferr_domain", .string("D")), ("cferr_code", .int64(1))])),
            ("argv", .dictionary([("x", .int64(1))]))
        ])
        XCTAssertThrowsError(try CryptexRemote.unwrap("install", value))
    }

    func testUnwrapCferrWithMissingFieldsStillFails() {
        let value = XpcValue.dictionary([("cferr", .dictionary([]))])
        do {
            _ = try CryptexRemote.unwrap("install", value)
            XCTFail("空 cferr 仍应算失败")
        } catch let error as CryptexRemoteError {
            guard case .routineFailed(_, let detail) = error else {
                return XCTFail("应当是 routineFailed，实际 \(error)")
            }
            XCTAssertTrue(detail.contains("unknown"), "缺字段时应回退为 unknown，实际：\(detail)")
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 既无 error 也无 argv 的响应属于格式错误，不是成功。
    func testUnwrapRejectsResponseWithoutErrorOrArgv() {
        let value = XpcValue.dictionary([("unrelated", .int64(1))])
        do {
            _ = try CryptexRemote.unwrap("install", value)
            XCTFail("缺少 error 与 argv 应当失败")
        } catch let error as CryptexRemoteError {
            guard case .invalidResponse = error else {
                return XCTFail("应当是 invalidResponse，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 只有 error（为 0）而没有 argv：按实现这是合法的「无返回」响应。
    func testUnwrapAllowsErrorOnlyResponse() throws {
        let value = XpcValue.dictionary([("error", .int64(0))])
        XCTAssertNil(try CryptexRemote.unwrap("install", value))
    }

    func testUnwrapRejectsNonDictionary() {
        for value in [XpcValue.null, .int64(1), .string("x"), .array([])] {
            do {
                _ = try CryptexRemote.unwrap("install", value)
                XCTFail("非字典响应应当失败：\(value)")
            } catch let error as CryptexRemoteError {
                guard case .invalidResponse = error else {
                    return XCTFail("应当是 invalidResponse，实际 \(error)")
                }
            } catch {
                XCTFail("意外错误：\(error)")
            }
        }
    }

    func testCryptexErrorsHaveReadableDescriptions() {
        let errors: [CryptexRemoteError] = [
            .serviceMissing,
            .unsupportedTransport,
            .responseTooLarge,
            .invalidResponse("install"),
            .routineFailed("install", "domain / 1")
        ]
        for error in errors {
            XCTAssertFalse((error.errorDescription ?? "").isEmpty, "\(error) 缺少可读描述")
        }
    }

    // MARK: - PSK identity 诊断

    /// identity 不能为空：RFC 8446 §4.2.11 规定 `opaque identity<1..2^16-1>`。
    ///
    /// 旧测试断言「当前实现用空标签」，正是它固化了那个缺陷——
    /// 真机实测空 identity 会让对端直接回 protocol_version(70)。
    /// 详细覆盖见 PSKIdentityTests。
    func testPSKIdentityIsNonEmpty() {
        let record = PairingRecord(
            deviceName: "设备",
            identifier: "ID-1",
            privateKey: Data(repeating: 0x11, count: 32),
            publicKey: Data(repeating: 0x22, count: 32),
            altIrk: Data(repeating: 0x33, count: 16),
            hostAltIRK: nil,
            deviceUDID: "00008140-0014356838A2201C",
            pairedAt: Date(timeIntervalSince1970: 0)
        )
        let identity = RSDPSKIdentity.value(for: record)
        XCTAssertGreaterThanOrEqual(identity.count, 1, "identity 下限是 1 字节")
        XCTAssertTrue(
            RSDPSKIdentity.description(identity).contains("字节"),
            "诊断文案应写出字节数，便于回传时判断"
        )
    }

    // MARK: - 登录提交状态

    func testIdleAndSubmittingHaveNoMessage() {
        XCTAssertNil(LoginSubmitState.idle.message)
        XCTAssertNil(LoginSubmitState.submitting.message)
        XCTAssertFalse(LoginSubmitState.idle.isSubmitting)
        XCTAssertTrue(LoginSubmitState.submitting.isSubmitting)
        XCTAssertFalse(LoginSubmitState.success.isSubmitting)
    }

    func testSuccessMessageIsSet() {
        XCTAssertEqual(LoginSubmitState.success.message, "账号已导入中转")
    }

    func testFailedMessageComesFromError() {
        XCTAssertEqual(
            LoginSubmitState.failed(.verificationRequired).message,
            "请输入 Apple 发来的六位验证码"
        )
        XCTAssertEqual(LoginSubmitState.failed(.cancelled).message, "已取消登录")
    }

    func testNeedsVerificationCodeForDedicatedCase() {
        XCTAssertTrue(LoginSubmitState.failed(.verificationRequired).needsVerificationCode)
    }

    /// rejected 里的 canContinue 为真时才需要补验证码。
    func testNeedsVerificationCodeDependsOnCanContinue() {
        XCTAssertTrue(
            LoginSubmitState.failed(.rejected("需要验证", true, nil)).needsVerificationCode
        )
        XCTAssertFalse(
            LoginSubmitState.failed(.rejected("密码错误", false, nil)).needsVerificationCode
        )
    }

    func testNeedsVerificationCodeIsFalseForOtherStates() {
        XCTAssertFalse(LoginSubmitState.idle.needsVerificationCode)
        XCTAssertFalse(LoginSubmitState.submitting.needsVerificationCode)
        XCTAssertFalse(LoginSubmitState.success.needsVerificationCode)
        XCTAssertFalse(LoginSubmitState.failed(.transport("网络错误")).needsVerificationCode)
        XCTAssertFalse(LoginSubmitState.failed(.rateLimited(30, "太频繁")).needsVerificationCode)
        XCTAssertFalse(LoginSubmitState.failed(.cancelled).needsVerificationCode)
    }

    func testRetryAfterOnlyForRateLimited() {
        XCTAssertEqual(LoginSubmitState.failed(.rateLimited(30, "太频繁")).retryAfter, 30)
        XCTAssertNil(LoginSubmitState.failed(.rejected("x", false, nil)).retryAfter)
        XCTAssertNil(LoginSubmitState.failed(.verificationRequired).retryAfter)
        XCTAssertNil(LoginSubmitState.idle.retryAfter)
        XCTAssertNil(LoginSubmitState.success.retryAfter)
    }

    func testLoginSubmitStateIsEquatable() {
        XCTAssertEqual(LoginSubmitState.idle, .idle)
        XCTAssertNotEqual(LoginSubmitState.idle, .submitting)
        XCTAssertEqual(
            LoginSubmitState.failed(.rateLimited(30, "x")),
            .failed(.rateLimited(30, "x"))
        )
        XCTAssertNotEqual(
            LoginSubmitState.failed(.rateLimited(30, "x")),
            .failed(.rateLimited(60, "x"))
        )
    }

    // MARK: - 登录错误文案

    func testLoginErrorMessages() {
        XCTAssertEqual(StoreLoginError.verificationRequired.message, "请输入 Apple 发来的六位验证码")
        XCTAssertEqual(StoreLoginError.rejected("密码错误", false, nil).message, "密码错误")
        XCTAssertEqual(StoreLoginError.rateLimited(30, "请求太频繁").message, "请求太频繁")
        XCTAssertEqual(StoreLoginError.transport("连接中断").message, "连接中断")
        XCTAssertEqual(StoreLoginError.cancelled.message, "已取消登录")
    }

    func testLoginErrorDescriptionMatchesMessage() {
        let errors: [StoreLoginError] = [
            .verificationRequired,
            .rejected("a", false, nil),
            .rateLimited(1, "b"),
            .transport("c"),
            .cancelled
        ]
        for error in errors {
            XCTAssertEqual(error.errorDescription, error.message)
        }
    }

    func testLoginErrorsAreEquatable() {
        XCTAssertEqual(StoreLoginError.cancelled, .cancelled)
        XCTAssertNotEqual(
            StoreLoginError.rejected("a", true, nil),
            .rejected("a", false, nil),
            "canContinue 差异必须体现在相等性上"
        )
        XCTAssertNotEqual(StoreLoginError.transport("a"), .transport("b"))
    }

    // MARK: - 账号凭据

    func testAccountCredentialsDefaults() {
        let credentials = AccountCredentials(appleId: "user@example.com", password: "pw")
        XCTAssertEqual(credentials.appleId, "user@example.com")
        XCTAssertEqual(credentials.password, "pw")
        XCTAssertNil(credentials.verificationCode, "默认不带验证码")
        XCTAssertFalse(credentials.continueVerification, "默认不续验")
    }

    // MARK: - 运行取消标志

    func testRunFlagCancelAndReset() {
        let flag = RSDRunFlag()
        XCTAssertFalse(flag.isCancelled)
        flag.cancel()
        XCTAssertTrue(flag.isCancelled)
        flag.reset()
        XCTAssertFalse(flag.isCancelled)
    }

    func testRunFlagIsIdempotent() {
        let flag = RSDRunFlag()
        flag.cancel()
        flag.cancel()
        XCTAssertTrue(flag.isCancelled, "重复取消不应翻转状态")
        flag.reset()
        flag.reset()
        XCTAssertFalse(flag.isCancelled)
    }

    /// 并发取消与重置不能产生中间态以外的意外结果（只断言终态合法）。
    func testRunFlagSurvivesConcurrentAccess() {
        let flag = RSDRunFlag()
        let iterations = 500
        DispatchQueue.concurrentPerform(iterations: iterations) { index in
            if index.isMultiple(of: 2) {
                flag.cancel()
            } else {
                _ = flag.isCancelled
            }
        }
        XCTAssertTrue(flag.isCancelled, "存在取消调用时终态应为已取消")
    }

    func testCancellationHandleMatchesRunFlagSemantics() {
        let handle = CancellationHandle()
        XCTAssertFalse(handle.isCancelled)
        handle.cancel()
        XCTAssertTrue(handle.isCancelled)
        handle.reset()
        XCTAssertFalse(handle.isCancelled)
    }
}
