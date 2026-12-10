import SwiftUI

/// 浮空底栏：手机上的页面切换。
/// 使用 GlassEffectContainer 让选中指示与外壳玻璃融合，切换时通过 glassEffectID 做形变而非淡入淡出。
struct LiquidDock: View {
    @Binding var route: WorkspaceRoute
    @Namespace private var dockNamespace
    @Environment(RelayModel.self) private var relay
    @Environment(AccountsModel.self) private var accounts

    var body: some View {
        GlassEffectContainer(spacing: 10) {
            HStack(spacing: 6) {
                ForEach(WorkspaceRoute.allCases) { item in
                    itemButton(item)
                }
            }
            .padding(7)
        }
        .glassEffect(.regular, in: Capsule())
        .animation(Motion.page, value: route)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("页面切换")
    }

    private func itemButton(_ item: WorkspaceRoute) -> some View {
        let selected = route == item
        return Button {
            guard route != item else { return }
            Feedback.tap()
            withAnimation(Motion.page) { route = item }
        } label: {
            HStack(spacing: 7) {
                Image(systemName: selected ? item.selectedSymbol : item.symbol)
                    .font(.system(size: 15, weight: .semibold))
                    .symbolEffect(.bounce, value: selected)
                if selected {
                    Text(item.title)
                        .font(.subheadline.weight(.semibold))
                        .fixedSize()
                }
                if let badge = badge(for: item), badge > 0 {
                    Text("\(badge)")
                        .font(.caption2.weight(.bold))
                        .monospacedDigit()
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Palette.accent.opacity(0.22), in: Capsule())
                }
            }
            .foregroundStyle(selected ? Palette.accent : .secondary)
            .padding(.horizontal, selected ? 16 : 14)
            .padding(.vertical, 9)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .glassEffect(
            selected ? .regular.tint(Palette.accent.opacity(0.30)).interactive() : .identity,
            in: Capsule()
        )
        .glassEffectID(item.id, in: dockNamespace)
        .accessibilityLabel(item.title)
        .accessibilityAddTraits(selected ? [.isSelected, .isButton] : .isButton)
    }

    private func badge(for item: WorkspaceRoute) -> Int? {
        switch item {
        case .relay: return nil
        case .accounts: return accounts.accounts.count
        }
    }
}

/// 宽屏侧栏：与底栏共用同一路由状态，视觉走玻璃列表面板。
struct WorkspaceSidebar: View {
    @Binding var route: WorkspaceRoute
    @Environment(AccountsModel.self) private var accounts

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(WorkspaceRoute.allCases) { item in
                sidebarButton(item)
            }
            Spacer(minLength: 0)
            sidebarFooter
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 16)
        .frame(maxHeight: .infinity, alignment: .top)
    }

    private func sidebarButton(_ item: WorkspaceRoute) -> some View {
        let selected = route == item
        return Button {
            guard route != item else { return }
            Feedback.tap()
            withAnimation(Motion.page) { route = item }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: selected ? item.selectedSymbol : item.symbol)
                    .frame(width: 22)
                Text(item.title)
                    .font(.body.weight(selected ? .semibold : .regular))
                Spacer(minLength: 4)
                if item == .accounts, !accounts.accounts.isEmpty {
                    Text("\(accounts.accounts.count)")
                        .font(.caption.weight(.semibold))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }
            .foregroundStyle(selected ? Palette.accent : .primary)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .contentShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
        }
        .buttonStyle(.plain)
        .glassCard(selected ? .emphasized : .plain, radius: 13, interactive: true)
        .accessibilityAddTraits(selected ? [.isSelected, .isButton] : .isButton)
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("RSD 走本机回环")
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text("10.7.0.1")
                .font(TypeScale.mono(.caption2))
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 8)
    }
}