import Foundation

extension ProcessInfo {
    /// 当前进程是否在跑单元测试。
    ///
    /// 测试 target 用真实 App 作 TEST_HOST，App 的 `.task` 会真实执行。
    /// 任何会发网络请求或长时间等待的启动逻辑都应先检查这个标志，
    /// 否则测试会被挂到超时（CI 上曾因此让整个 test job 被取消）。
    var isRunningUnitTests: Bool {
        environment["XCTestConfigurationFilePath"] != nil
            || environment["XCTestBundlePath"] != nil
            || environment["SWIFT_TESTING_ENABLED"] != nil
            || NSClassFromString("XCTestCase") != nil
    }
}
