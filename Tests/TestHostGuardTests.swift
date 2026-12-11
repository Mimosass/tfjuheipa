import XCTest
@testable import TFRelay

/// 测试宿主守卫的测试。
///
/// 单元测试用真实 App 作 TEST_HOST，App 的 `.task` 会真实执行。
/// 曾在 CI 上因为 AccountsPage 发出真实请求（http://tfrelay.local/...），
/// 把测试挂到超时、整个 job 被取消。
final class TestHostGuardTests: XCTestCase {

    func testDetectsUnitTestEnvironment() {
        // 测试进程里 XCTestCase 必然存在。
        XCTAssertTrue(
            ProcessInfo.processInfo.isRunningUnitTests,
            "测试进程必须能识别自己，否则 App 启动逻辑会发真实请求"
        )
    }

    @MainActor
    func testGuardPreventsAccountLoad() {
        // 守卫为真时，AppRootView / AccountsPage 都不会发起请求。
        XCTAssertTrue(ProcessInfo.processInfo.isRunningUnitTests)
        // 账号模型不应在测试里自动加载。
        let model = AccountsModel()
        XCTAssertEqual(model.accounts.count, 0, "测试里不应自动拉取账号")
        XCTAssertFalse(model.isBusy, "测试里不应有进行中的加载")
    }

    @MainActor
    func testRelayModelDoesNotProbeOnInit() {
        // RelayModel 的 init 不应发请求；探测只在 bootstrap() 里。
        let model = RelayModel()
        XCTAssertFalse(model.isBusy)
        XCTAssertNil(model.failureMessage)
    }
}
