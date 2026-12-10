import SwiftUI

/// 工作台主体：两个页面常驻，路由只由轻量展示宿主消费。
struct WorkspaceBody: View {
    @Binding var route: WorkspaceRoute
    @Environment(ThemeStore.self) private var theme

    /// 唯一布局阈值：可用宽度小于 760pt 使用手机布局。
    static let wideThreshold: CGFloat = 760

    var body: some View {
        GeometryReader { proxy in
            let isWide = proxy.size.width >= Self.wideThreshold
            Group {
                if isWide {
                    wideLayout
                } else {
                    compactLayout
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: 手机

    private var compactLayout: some View {
        pageStack
            .safeAreaInset(edge: .top, spacing: 0) {
                WorkspaceHeader(compact: true)
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                LiquidDock(route: $route)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 8)
            }
    }

    // MARK: iPad / 宽窗口

    private var wideLayout: some View {
        HStack(spacing: 0) {
            WorkspaceSidebar(route: $route)
                .frame(width: 232)
            Divider()
                .opacity(0.25)
            pageStack
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            WorkspaceHeader(compact: false)
        }
    }

    // MARK: 常驻页面

    private var pageStack: some View {
        ZStack {
            RelayPage()
                .opacity(route == .relay ? 1 : 0)
                .allowsHitTesting(route == .relay)
                .accessibilityHidden(route != .relay)

            AccountsPage()
                .opacity(route == .accounts ? 1 : 0)
                .allowsHitTesting(route == .accounts)
                .accessibilityHidden(route != .accounts)
        }
        .animation(Motion.page, value: route)
    }
}