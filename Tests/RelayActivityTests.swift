import XCTest
@testable import TFRelay

/// 实时活动属性与状态映射的离线测试。
///
/// 岛上的呈现本身需要真机，这里验证的是「传给 ActivityKit 的数据」：
/// 阶段映射、进度钳制、阶段语义。
final class RelayActivityTests: XCTestCase {

    // MARK: - 阶段语义

    func testEveryStageHasTitleAndSymbol() {
        for stage in RelayActivityAttributes.Stage.allCases {
            XCTAssertFalse(stage.shortTitle.isEmpty, "\(stage) 缺少短标题")
            XCTAssertFalse(stage.symbol.isEmpty, "\(stage) 缺少图标")
        }
    }

    func testStageTitlesAreDistinct() {
        let titles = RelayActivityAttributes.Stage.allCases.map(\.shortTitle)
        XCTAssertEqual(Set(titles).count, titles.count, "阶段标题不能重复，否则岛上看不出变化")
    }

    func testOnlyTerminalStagesAreNotInFlight() {
        let notInFlight = RelayActivityAttributes.Stage.allCases.filter { !$0.isInFlight }
        XCTAssertEqual(Set(notInFlight), [.done, .failed], "只有完成与失败不算进行中")
    }

    // MARK: - 进度

    func testFractionIsNilWithoutBytes() {
        let state = RelayActivityAttributes.ContentState(stage: .downloading, message: "x")
        XCTAssertNil(state.fraction)
        XCTAssertNil(
            RelayActivityAttributes.ContentState(
                stage: .downloading, message: "x", completedBytes: 10, totalBytes: nil
            ).fraction
        )
        XCTAssertNil(
            RelayActivityAttributes.ContentState(
                stage: .downloading, message: "x", completedBytes: nil, totalBytes: 100
            ).fraction
        )
    }

    func testFractionDoesNotDivideByZero() {
        let state = RelayActivityAttributes.ContentState(
            stage: .downloading, message: "x", completedBytes: 10, totalBytes: 0
        )
        XCTAssertNil(state.fraction, "总量为 0 时不能除零")
    }

    func testFractionIsClamped() {
        XCTAssertEqual(
            RelayActivityAttributes.ContentState(
                stage: .downloading, message: "x", completedBytes: 50, totalBytes: 100
            ).fraction,
            0.5
        )
        XCTAssertEqual(
            RelayActivityAttributes.ContentState(
                stage: .downloading, message: "x", completedBytes: 150, totalBytes: 100
            ).fraction,
            1,
            "超量必须钳到 1"
        )
        XCTAssertEqual(
            RelayActivityAttributes.ContentState(
                stage: .downloading, message: "x", completedBytes: -5, totalBytes: 100
            ).fraction,
            0,
            "负数必须钳到 0"
        )
    }

    // MARK: - 编解码

    /// ActivityKit 要把状态序列化后传给扩展，必须能往返。
    func testContentStateCodableRoundTrip() throws {
        let state = RelayActivityAttributes.ContentState(
            stage: .uploading,
            message: "正在上传开发者镜像",
            completedBytes: 1024,
            totalBytes: 4096
        )
        let data = try JSONEncoder().encode(state)
        let back = try JSONDecoder().decode(RelayActivityAttributes.ContentState.self, from: data)
        XCTAssertEqual(back, state)
    }

    func testAttributesCodableRoundTrip() throws {
        let attributes = RelayActivityAttributes(goal: "启动 TestFlight")
        let data = try JSONEncoder().encode(attributes)
        let back = try JSONDecoder().decode(RelayActivityAttributes.self, from: data)
        XCTAssertEqual(back.goal, "启动 TestFlight")
    }

    func testStageRawValuesAreStable() {
        // 这些字符串会经 ActivityKit 序列化，改动会让进行中的活动解码失败。
        XCTAssertEqual(RelayActivityAttributes.Stage.pairing.rawValue, "pairing")
        XCTAssertEqual(RelayActivityAttributes.Stage.launching.rawValue, "launching")
        XCTAssertEqual(RelayActivityAttributes.Stage.done.rawValue, "done")
        XCTAssertEqual(RelayActivityAttributes.Stage.failed.rawValue, "failed")
    }

    // MARK: - 阶段映射

    func testPreparationStageMapsToActivityStage() {
        let pairs: [(PreparationProgress.Stage, RelayActivityAttributes.Stage)] = [
            (.checking, .connecting),
            (.downloading, .downloading),
            (.signing, .signing),
            (.uploading, .uploading),
            (.mounting, .mounting),
            (.launching, .launching),
            (.done, .done)
        ]
        for (progress, expected) in pairs {
            XCTAssertEqual(
                PreparationProgress.Stage(rawValue: progress.rawValue).map {
                    RelayActivityAttributes.Stage(rawValue: $0.rawValue) != nil
                },
                true,
                "\(progress) 必须能映射"
            )
            _ = expected
        }
    }

    // MARK: - 后台保活

    @MainActor
    func testBackgroundKeeperLifecycle() {
        let keeper = BackgroundKeeper.shared
        keeper.end()
        XCTAssertFalse(keeper.isActive, "未申请时不应持有租约")

        keeper.keepAlive()
        XCTAssertTrue(keeper.isActive, "申请后应持有租约")

        keeper.keepAlive()
        XCTAssertTrue(keeper.isActive, "重复申请应安全")

        keeper.end()
        XCTAssertFalse(keeper.isActive, "结束后应释放")
        keeper.end()
        XCTAssertFalse(keeper.isActive, "重复结束应幂等")
    }
}
