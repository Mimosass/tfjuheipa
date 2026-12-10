import SwiftUI

/// 顶栏：品牌字标、当前页状态与外观入口。手机使用细分隔，宽屏保留同一内容但左对齐。
struct WorkspaceHeader: View {
    var compact: Bool
    @Environment(ThemeStore.self) private var theme
    @Environment(RelayModel.self) private var relay

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            HStack(spacing: 0) {
                Text("TestFlight")
                    .foregroundStyle(.primary)
                Text(" Relay")
                    .foregroundStyle(Palette.accent)
            }
            .font(TypeScale.wordmark(compact ? 26 : 30))
            .lineLimit(1)
            .minimumScaleFactor(0.7)

            Spacer(minLength: 8)

            StatusPill(
                text: relay.headerStatusText,
                color: relay.headerStatusColor,
                pulsing: relay.isBusy
            )

            appearanceMenu
        }
        .padding(.horizontal, compact ? 20 : 24)
        .padding(.top, compact ? 6 : 10)
        .padding(.bottom, compact ? 10 : 14)
        .background(.clear)
    }

    private var appearanceMenu: some View {
        Menu {
            Picker("外观", selection: Binding(
                get: { theme.preference },
                set: { theme.preference = $0 }
            )) {
                ForEach(AppearancePreference.allCases) { preference in
                    Label(preference.label, systemImage: preference.symbol)
                        .tag(preference)
                }
            }
        } label: {
            Image(systemName: theme.preference.symbol)
                .font(.body.weight(.semibold))
                // 视觉直径保持紧凑，命中区域补到 44pt（iOS 触摸目标下限）。
                .frame(width: 44, height: 44)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .glassSurface(.plain, in: Circle(), interactive: true)
        .accessibilityLabel("外观：\(theme.preference.label)")
    }
}