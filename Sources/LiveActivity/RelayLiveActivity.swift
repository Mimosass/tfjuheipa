import ActivityKit
import SwiftUI
import WidgetKit

/// 灵动岛与锁屏实时活动：全程显示中转任务状态。
@main
struct RelayActivityBundle: WidgetBundle {
    var body: some Widget {
        RelayLiveActivity()
    }
}

struct RelayLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: RelayActivityAttributes.self) { context in
            // 锁屏 / 通知中心呈现
            LockScreenView(context: context)
        } dynamicIsland: { context in
            DynamicIsland {
                // 展开
                DynamicIslandExpandedRegion(.leading) {
                    Image(systemName: context.state.stage.symbol)
                        .font(.title2)
                        .foregroundStyle(context.state.stage == .failed ? .red : .accentColor)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if let fraction = context.state.fraction {
                        Text(fraction, format: .percent.precision(.fractionLength(0)))
                            .font(.headline.monospacedDigit())
                    } else if context.state.stage.isInFlight {
                        ProgressView().tint(.accentColor)
                    }
                }
                DynamicIslandExpandedRegion(.center) {
                    Text(context.state.stage.shortTitle)
                        .font(.headline)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(context.state.message)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        if let fraction = context.state.fraction {
                            ProgressView(value: fraction)
                                .tint(.accentColor)
                        }
                    }
                }
            } compactLeading: {
                Image(systemName: context.state.stage.symbol)
                    .foregroundStyle(context.state.stage == .failed ? .red : .accentColor)
            } compactTrailing: {
                if let fraction = context.state.fraction {
                    Text(fraction, format: .percent.precision(.fractionLength(0)))
                        .font(.caption2.monospacedDigit())
                } else if context.state.stage.isInFlight {
                    ProgressView().tint(.accentColor)
                }
            } minimal: {
                Image(systemName: context.state.stage.symbol)
                    .foregroundStyle(context.state.stage == .failed ? .red : .accentColor)
            }
        }
    }
}

/// 锁屏上的呈现。
private struct LockScreenView: View {
    let context: ActivityViewContext<RelayActivityAttributes>

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: context.state.stage.symbol)
                    .font(.title3)
                    .foregroundStyle(context.state.stage == .failed ? .red : .accentColor)
                Text(context.state.stage.shortTitle)
                    .font(.headline)
                Spacer()
                if let fraction = context.state.fraction {
                    Text(fraction, format: .percent.precision(.fractionLength(0)))
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            Text(context.state.message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            if let fraction = context.state.fraction {
                ProgressView(value: fraction)
                    .tint(.accentColor)
            }
            Text(context.attributes.goal)
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
        .padding(14)
    }
}
