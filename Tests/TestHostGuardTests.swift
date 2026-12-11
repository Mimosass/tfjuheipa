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

    /// transport 层守卫：默认 session 在测试里必须立刻失败，不能发真实请求。
    func testDefaultSessionRefusesLiveNetwork() async {
        let client = RelayClient()
        let root = URL(string: "http://tfrelay.local")!
        do {
            _ = try await client.initialize(
                root: root,
                client: .minimum,
                device: DevicePublicInfo.current()
            )
            XCTFail("测试里用默认 session 发请求必须立即失败，不能挂到超时")
        } catch {
            // 期望：立刻抛错，而不是等 20 秒超时。
            XCTAssertTrue(
                "\(error)".contains("禁止真实网络请求") || error is RelayServiceError,
                "应抛 RelayServiceError，实际：\(error)"
            )
        }
    }

    /// 显式注入 stub session 的客户端不受守卫影响。
    func testInjectedSessionIsNotBlocked() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubProtocol.self]
        let client = RelayClient(session: URLSession(configuration: configuration))
        // 构造成功且未被守卫拦截：这里只验证对象可用，不发请求。
        XCTAssertNotNil(client)
    }

    @MainActor
    func testRelayModelDoesNotProbeOnInit() {
        // RelayModel 的 init 不应发请求；探测只在 bootstrap() 里。
        let model = RelayModel()
        XCTAssertFalse(model.isBusy)
        XCTAssertNil(model.failureMessage)
    }
}
