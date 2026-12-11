import UIKit

/// 配对/启动期间的后台保活。
///
/// 为什么需要：点「开始配对」后用户要切到系统设置完成配对，App 进入后台。
/// iOS 会挂起后台进程，Bonjour 监听随之停摆——设备扫描时找不到服务，
/// 表现为「能找到但很快消失」「来不及配对」。
///
/// 源项目用 `BackgroundKeeper.keepAlive()` 做同一件事（src/relay/launchIntent.ts、
/// src/pages/relay/useRelay.ts），本实现此前完全没有保活，这是配对失败的根因。
///
/// `beginBackgroundTask` 只给出有限的额外执行时间（通常约 30 秒，
/// 系统可能更短），且不会让 App 无限驻留——所以它只够覆盖
/// 「用户切到设置页点一下配对」这个动作窗口，不是长期后台。
@MainActor
final class BackgroundKeeper {
    static let shared = BackgroundKeeper()

    private var task: UIBackgroundTaskIdentifier = .invalid
    private var expiredHandler: (() -> Void)?

    /// 申请后台执行时间。重复调用安全：已有租约时不再重复申请。
    func keepAlive(onExpire: (() -> Void)? = nil) {
        guard task == .invalid else { return }
        expiredHandler = onExpire

        task = UIApplication.shared.beginBackgroundTask(withName: "tf-relay.pairing") { [weak self] in
            // 系统即将回收：让上层先收尾（关闭监听、写日志），再结束租约。
            guard let self else { return }
            let handler = self.expiredHandler
            self.expiredHandler = nil
            handler?()
            self.end()
        }
    }

    /// 主动结束租约。任务完成或失败时必须调用，否则会耗尽后台配额。
    func end() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
        expiredHandler = nil
    }

    /// 当前是否持有租约。
    var isActive: Bool { task != .invalid }

    /// 剩余的后台时间（秒）；未持有租约时为 0。
    var remaining: TimeInterval {
        guard task != .invalid else { return 0 }
        return UIApplication.shared.backgroundTimeRemaining
    }
}
