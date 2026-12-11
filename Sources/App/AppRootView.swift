import SwiftUI

/// 工作台路由。两个页面常驻，切换只改变展示宿主，不重建账号模型、表单或中转任务。
enum WorkspaceRoute: String, CaseIterable, Identifiable, Hashable {
    case relay
    case accounts

    var id: String { rawValue }

    var title: String {
        switch self {
        case .relay: return "中转"
        case .accounts: return "账号"
        }
    }

    var symbol: String {
        switch self {
        case .relay: return "paperplane"
        case .accounts: return "person.2"
        }
    }

    var selectedSymbol: String {
        switch self {
        case .relay: return "paperplane.fill"
        case .accounts: return "person.2.fill"
        }
    }
}

/// 根组件树：主题 → 环境 → 工作台。
/// 与源项目一致：AppRoot 只持有稳定控制器（主题、路由、两个常驻模型），
/// 局部状态由各自的叶组件持有。
struct AppRootView: View {
    @State private var theme = ThemeStore()
    @State private var route: WorkspaceRoute = .relay
    @State private var relay = RelayModel()
    @State private var accounts = AccountsModel()

    var body: some View {
        ZStack {
            AmbientBackground()

            WorkspaceBody(route: $route)
                .environment(relay)
                .environment(accounts)
                .environment(theme)
        }
        .preferredColorScheme(theme.preference.colorScheme)
        .tint(Palette.accent)
        .sheet(isPresented: $showPairingImport) {
            PairingImportSheet(
                onFile: { url in
                    relay.importPairing(file: url)
                    showPairingImport = false
                },
                onPaste: {
                    showPastePairing = true
                },
                onCancel: { showPairingImport = false }
            )
        }
        .sheet(isPresented: $showPastePairing) {
            PastePairingView(
                onConfirmRecord: { record in
                    relay.importPairing(record: record, source: "粘贴")
                    showPastePairing = false
                },
                onCancel: { showPastePairing = false }
            )
        }
        .sheet(isPresented: $showSharePairing) {
            if let path = sharePath {
                ShareSheet(file: path)
            }
        }
        .task {
            // 单元测试用真实 App 作 TEST_HOST：此时不启动任何 UI 逻辑。
            // 否则 AccountsPage.task 会发真实请求到中转地址，把测试挂到超时
            // （CI 日志确认：请求 http://tfrelay.local/api/v1/control/initialize
            // 挂 13 分钟后任务被取消）。
            guard !ProcessInfo.processInfo.isRunningUnitTests else { return }
            // 账号只负责从本机缓存恢复展示；真实数据要等用户主动刷新。
            accounts.restore()
            await relay.bootstrap()
        }
        .onReceive(NotificationCenter.default.publisher(for: TFRelayNotification.importPairingRequested)) { _ in
            showPairingImport = true
        }
        .onReceive(NotificationCenter.default.publisher(for: TFRelayNotification.exportPairingRequested)) { note in
            if let path = note.userInfo?["url"] as? String {
                sharePath = path
                showSharePairing = true
            }
        }
    }

    @State private var showPairingImport = false
    @State private var showPastePairing = false
    @State private var showSharePairing = false
    @State private var sharePath: String?
}