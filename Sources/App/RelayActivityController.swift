import ActivityKit
import Foundation
import OSLog

/// 实时活动的 App 侧驱动：创建、更新、显式结束。
///
/// 生命周期要点（参考 ios-live-activity-lifecycle）：
/// - `staleDate` 只标记过时，**不会**结束活动；必须显式 `end`
/// - 成功、失败、取消三条路径都要收尾，否则岛会残留
/// - 收尾幂等：主流程与看门狗可能同时到点
/// - App 启动时清理上次被杀残留的活动
@MainActor
final class RelayActivityController {
    static let shared = RelayActivityController()

    private let logger = Logger(subsystem: "com.zhengkuo.tfrelay", category: "live-activity")
    private var activity: Activity<RelayActivityAttributes>?
    private var finished = false

    /// 实时活动是否可用（用户可能在系统设置里关掉）。
    static var isEnabled: Bool {
        ActivityAuthorizationInfo().areActivitiesEnabled
    }

    // MARK: 创建

    /// 上岛失败的原因（供界面写入运行日志，否则用户看不到）。
    private(set) var lastFailure: String?

    /// 开始一次任务活动。失败不阻断任务，但原因必须对用户可见。
    func begin(goal: String, stage: RelayActivityAttributes.Stage, message: String) {
        guard Self.isEnabled else {
            lastFailure = "系统未开启实时活动（设置 → 本 App → 实时活动）"
            logger.notice("实时活动未启用，跳过上岛")
            return
        }
        // 每次开始都重置收尾标志。
        finished = false
        endLeftovers()

        let attributes = RelayActivityAttributes(goal: goal)
        let state = RelayActivityAttributes.ContentState(stage: stage, message: message)
        do {
            activity = try Activity.request(
                attributes: attributes,
                content: ActivityContent(state: state, staleDate: nil)
            )
            lastFailure = nil
            logger.notice("实时活动已创建：\(goal, privacy: .public)")
        } catch {
            // 创建失败不影响主流程，但原因要留给界面显示。
            lastFailure = "上岛失败：\(error.localizedDescription)"
            logger.error("实时活动创建失败：\(error.localizedDescription, privacy: .public)")
            activity = nil
        }
    }

    // MARK: 更新

    func update(
        stage: RelayActivityAttributes.Stage,
        message: String,
        completedBytes: Int64? = nil,
        totalBytes: Int64? = nil
    ) {
        guard let activity, !finished else { return }
        let state = RelayActivityAttributes.ContentState(
            stage: stage,
            message: message,
            completedBytes: completedBytes,
            totalBytes: totalBytes
        )
        Task {
            await activity.update(ActivityContent(state: state, staleDate: nil))
        }
    }

    // MARK: 收尾

    /// 显式结束。成功、失败、取消三条路径都要走这里。
    func finish(stage: RelayActivityAttributes.Stage, message: String) {
        guard !finished else { return }
        finished = true
        guard let activity else { return }

        let state = RelayActivityAttributes.ContentState(stage: stage, message: message)
        Task {
            await activity.end(
                ActivityContent(state: state, staleDate: nil),
                dismissalPolicy: .immediate
            )
            self.logger.notice("实时活动已结束：\(stage.rawValue, privacy: .public)")
        }
        self.activity = nil
    }

    /// App 被杀后活动会残留，启动时强制清理。
    func endLeftovers() {
        Task {
            for leftover in Activity<RelayActivityAttributes>.activities {
                await leftover.end(nil, dismissalPolicy: .immediate)
            }
        }
    }

    /// 是否持有进行中的活动。
    var isActive: Bool { activity != nil && !finished }
}
