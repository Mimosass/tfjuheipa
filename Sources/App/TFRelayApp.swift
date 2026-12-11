import SwiftUI

@main
struct TFRelayApp: App {
    init() {
        // App 被杀后实时活动会残留在岛上，启动时强制清理。
        Task { @MainActor in
            RelayActivityController.shared.endLeftovers()
        }
    }

    var body: some Scene {
        WindowGroup {
            AppRootView()
        }
    }
}

// MARK: - 跨层通知

enum TFRelayNotification {
    /// 请求 App 弹出系统分享面板（配对内容导出）。
    static let exportPairingRequested = Notification.Name("tf-relay.export-pairing")
    /// 请求 App 提供配对内容导入入口。
    static let importPairingRequested = Notification.Name("tf-relay.import-pairing")
}