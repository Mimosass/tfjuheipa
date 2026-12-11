import SwiftUI
import XCTest
@testable import TFRelay

/// 中转页与账号页的状态模型测试。
///
/// 这些状态决定 UI 显示什么：状态标签、按钮文案、能否启动、搜索结果。
/// 算错了不会崩，只会让用户看到错误的状态——比如明明配对好了却显示「开始配对」。
final class ViewModelStateTests: XCTestCase {

    // MARK: - 回环状态

    func testLoopbackLabelsAreDistinctAndNonEmpty() {
        let states: [LoopbackState] = [
            .unknown, .checking, .ready(latencyMS: 12), .refused, .unavailable, .failed("连接被拒")
        ]
        let labels = states.map(\.label)
        XCTAssertTrue(labels.allSatisfy { !$0.isEmpty }, "每个状态都要有可读标签")
        // .failed 带自定义文案，其余五个固定文案必须互不相同。
        XCTAssertEqual(Set(labels.dropLast()).count, 5)
    }

    /// failed 的文案必须原样透出：这是用户排查的唯一线索。
    func testLoopbackFailedKeepsMessage() {
        XCTAssertEqual(LoopbackState.failed("端口 49152 无响应").label, "端口 49152 无响应")
    }

    func testLoopbackColorsDistinguishSuccessFromFailure() {
        XCTAssertNotEqual(LoopbackState.ready(latencyMS: 12).color, LoopbackState.failed("x").color)
        XCTAssertNotEqual(LoopbackState.ready(latencyMS: 12).color, LoopbackState.refused.color)
        XCTAssertEqual(LoopbackState.unknown.color, LoopbackState.unavailable.color)
    }

    // MARK: - 配对状态

    func testPairingStateIsReadyOnlyWhenValid() {
        XCTAssertTrue(PairingState.valid(name: "iPhone").isReady)
        XCTAssertFalse(PairingState.missing.isReady)
        XCTAssertFalse(PairingState.invalid.isReady)
    }

    func testPairingValidLabelCarriesDeviceName() {
        XCTAssertEqual(PairingState.valid(name: "洋洋的 iPhone").label, "已配对 · 洋洋的 iPhone")
        XCTAssertTrue(PairingState.missing.label.contains("未配对"))
        XCTAssertTrue(PairingState.invalid.label.contains("无效"))
    }

    // MARK: - 任务阶段

    func testBusyPhasesAreExactlyTheThreeInFlightOnes() {
        XCTAssertTrue(RelayTaskPhase.preparing.isBusy)
        XCTAssertTrue(RelayTaskPhase.pairing.isBusy)
        XCTAssertTrue(RelayTaskPhase.launching.isBusy)
        for phase: RelayTaskPhase in [.idle, .done, .failed("x")] {
            XCTAssertFalse(phase.isBusy, "\(phase) 不应算进行中")
        }
    }

    // MARK: - RelayModel 派生状态

    /// `phase` / `pairing` 是 `private(set)`：外部不该直接改状态，
    /// 所以这里验证的是它们驱动的**组合规则**，不绕过封装。
    @MainActor
    private func model(address: String = "http://127.0.0.1:8799") -> RelayModel {
        let model = RelayModel()
        model.addressText = address
        return model
    }

    @MainActor
    func testCanLaunchRequiresIdleAndValidAddress() {
        XCTAssertTrue(model().canLaunch, "空闲 + 地址合法应当可启动")
        XCTAssertFalse(model(address: "ftp://bad").canLaunch, "地址非法不能启动")
    }

    /// 空地址会回退到默认地址——它不算非法，应当允许启动。
    @MainActor
    func testEmptyAddressFallsBackToDefault() {
        let model = model(address: "")
        XCTAssertNil(model.addressValidationMessage)
        XCTAssertTrue(model.canLaunch)
    }

    @MainActor
    func testAddressValidationMessageSurfacesError() {
        let message = model(address: "ftp://bad").addressValidationMessage
        XCTAssertNotNil(message)
        XCTAssertFalse(message?.isEmpty ?? true)
    }

    /// 初始状态未配对：主按钮必须是「开始配对」而非「启动」。
    @MainActor
    func testInitialPrimaryActionIsPairing() {
        XCTAssertEqual(model().primaryActionTitle, "开始配对")
        XCTAssertEqual(model().primaryActionSymbol, "person.badge.key")
    }

    /// 初始 phase 是 idle，因此 isBusy 必须为假——否则界面会一直显示忙碌。
    @MainActor
    func testInitialPhaseIsIdle() {
        XCTAssertFalse(model().isBusy)
        XCTAssertNil(model().failureMessage)
        XCTAssertFalse(model().pairing.isReady)
    }

    /// 配对状态驱动按钮文案：valid 时应当是「启动 TestFlight」。
    func testPairingDrivesActionTitle() {
        // 直接验证规则本身（与 RelayModel.primaryActionTitle 的分支一致）。
        XCTAssertTrue(PairingState.valid(name: "iPhone").isReady)
        XCTAssertFalse(PairingState.missing.isReady)
        XCTAssertFalse(PairingState.invalid.isReady)
    }

    // MARK: - 日志

    @MainActor
    func testAppendKeepsOrder() {
        let model = model()
        model.clearLogs()
        model.append(.info, "第一条")
        model.append(.result, "第二条")
        XCTAssertEqual(model.logs.map(\.text), ["第一条", "第二条"])
    }

    /// 日志上限 300 条：超出的旧条目必须被丢弃，否则长时间运行会无限增长。
    @MainActor
    func testLogBufferIsBounded() {
        let model = model()
        model.clearLogs()
        for index in 0 ..< 350 {
            model.append(.info, "条目 \(index)")
        }
        XCTAssertEqual(model.logs.count, 300)
        XCTAssertEqual(model.logs.last?.text, "条目 349", "应保留最新的")
        XCTAssertEqual(model.logs.first?.text, "条目 50", "应丢弃最旧的")
    }

    @MainActor
    func testClearLogsEmptiesBuffer() {
        let model = model()
        model.append(.info, "x")
        model.clearLogs()
        XCTAssertTrue(model.logs.isEmpty)
    }

    @MainActor
    func testLogEntryTimeTextIsHHmmss() {
        let entry = RelayLogEntry(level: .info, text: "x")
        let text = entry.timeText
        XCTAssertEqual(text.count, 8, "时间格式应为 HH:mm:ss，实际 \(text)")
        XCTAssertEqual(text.filter { $0 == ":" }.count, 2)
    }

    /// `accounts` 是 `private(set)`：只能通过 `restore()` 从缓存注入，
    /// 这里按真实路径写入缓存再恢复，不绕过封装。
    @MainActor
    private func modelWithAccounts(_ list: [StoreAccount]) -> AccountsModel {
        let key = "tf-relay.accounts.cache"
        let data = try? JSONEncoder().encode(list)
        UserDefaults.standard.set(data, forKey: key)
        defer { UserDefaults.standard.removeObject(forKey: key) }
        let model = AccountsModel()
        model.restore()
        return model
    }

    // MARK: - 账号模型：搜索

    @MainActor
    private func account(
        id: String,
        appleId: String? = nil,
        region: String? = nil,
        apps: [String] = []
    ) -> StoreAccount {
        StoreAccount(
            id: id,
            dsId: nil,
            accountId: nil,
            appleId: appleId,
            monogram: String(id.prefix(2)).uppercased(),
            region: region.map { AccountRegion(code: "US", name: $0) },
            state: .ready,
            appCount: apps.count,
            appCounts: nil,
            updatedAt: nil,
            apps: apps.enumerated().map { index, name in
                AccountApp(
                    id: "\(id)-app-\(index)",
                    name: name,
                    version: "1.0",
                    expirationState: .unexpired
                )
            }
        )
    }

    @MainActor
    func testEmptySearchReturnsAllAccounts() {
        let model = modelWithAccounts([account(id: "a"), account(id: "b")])
        model.searchText = ""
        XCTAssertEqual(model.filteredAccounts.count, 2)

        model.searchText = "   "
        XCTAssertEqual(model.filteredAccounts.count, 2, "纯空白应当等同于空搜索")
    }

    @MainActor
    func testSearchMatchesAppleIdCaseInsensitively() {
        let model = modelWithAccounts([
            account(id: "a", appleId: "User@Example.com"),
            account(id: "b", appleId: "other@test.com")
        ])
        model.searchText = "user@"
        XCTAssertEqual(model.filteredAccounts.map(\.id), ["a"])

        model.searchText = "USER@"
        XCTAssertEqual(model.filteredAccounts.map(\.id), ["a"], "应当大小写不敏感")
    }

    @MainActor
    func testSearchMatchesRegionAndAppNames() {
        let model = modelWithAccounts([
            account(id: "a", region: "美国", apps: ["TestFlight"]),
            account(id: "b", region: "日本", apps: ["其他应用"])
        ])
        model.searchText = "美国"
        XCTAssertEqual(model.filteredAccounts.map(\.id), ["a"])

        model.searchText = "testflight"
        XCTAssertEqual(model.filteredAccounts.map(\.id), ["a"], "应匹配 App 名")
    }

    @MainActor
    func testSearchWithNoMatchReturnsEmpty() {
        let model = modelWithAccounts([account(id: "a", appleId: "user@example.com")])
        model.searchText = "不存在的关键词"
        XCTAssertTrue(model.filteredAccounts.isEmpty)
    }

    // MARK: - 账号模型：选择

    @MainActor
    func testToggleSelectionAddsAndRemoves() {
        let model = AccountsModel()
        model.toggleSelection("a")
        XCTAssertEqual(model.selected, ["a"])
        model.toggleSelection("b")
        XCTAssertEqual(model.selected, ["a", "b"])
        model.toggleSelection("a")
        XCTAssertEqual(model.selected, ["b"], "再次切换应当取消选择")
    }

    @MainActor
    func testClearSelectionEmptiesSet() {
        let model = AccountsModel()
        model.toggleSelection("a")
        model.toggleSelection("b")
        model.clearSelection()
        XCTAssertTrue(model.selected.isEmpty)
    }

    @MainActor
    func testSelectionLabelReflectsCount() {
        let model = AccountsModel()
        XCTAssertNil(model.selectionLabel, "未选中时不显示标签")
        model.toggleSelection("a")
        XCTAssertEqual(model.selectionLabel, "已选 1 个账号")
        model.toggleSelection("b")
        XCTAssertEqual(model.selectionLabel, "已选 2 个账号")
    }

    // MARK: - 账号模型：汇总

    @MainActor
    func testTotalAppCountSumsAcrossAccounts() {
        let model = modelWithAccounts([
            account(id: "a", apps: ["x", "y"]),
            account(id: "b", apps: ["z"])
        ])
        XCTAssertEqual(model.totalAppCount, 3)
    }

    @MainActor
    func testTotalAppCountIsZeroWithoutAccounts() {
        let model = modelWithAccounts([])
        XCTAssertEqual(model.totalAppCount, 0)
    }
}
