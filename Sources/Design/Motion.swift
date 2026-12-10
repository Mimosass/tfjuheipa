import SwiftUI
import UIKit

// MARK: - 动效

/// 项目动效配置。原则：
/// 1. 状态切换必须走 withAnimation 包裹真实提交，不用延时拼接；
/// 2. 卡片展开/收起统一使用卡片事务，保证高度与内容同一弹簧；
/// 3. 进出视图声明 Transition，不只设置过渡却硬切。
enum Motion {
    /// 卡片尺寸变化（展开详情、确认层）。
    static let card: Animation = .spring(response: 0.42, dampingFraction: 0.82)
    /// 页面级切换。
    static let page: Animation = .smooth(duration: 0.32)
    /// 轻量状态变化（状态点、勾选）。
    static let state: Animation = .snappy(duration: 0.24)
    /// 内容插入/移除。
    static let content: Animation = .spring(response: 0.36, dampingFraction: 0.86)

    /// 卡片展开使用的事务。
    static func cardTransaction() -> Transaction {
        var transaction = Transaction(animation: card)
        transaction.isContinuous = true
        return transaction
    }
}

// MARK: - 数字滚动

/// 数字文本：变化时使用系统 contentTransition，不逐帧刷新。
struct NumericText: View {
    var value: Int
    var font: Font = TypeScale.cardTitle

    var body: some View {
        Text("\(value)")
            .font(font)
            .contentTransition(.numericText(value: Double(value)))
    }
}

// MARK: - 触觉反馈

enum Feedback {
    @MainActor
    static func tap() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }

    @MainActor
    static func success() {
        UINotificationFeedbackGenerator().notificationOccurred(.success)
    }

    @MainActor
    static func warning() {
        UINotificationFeedbackGenerator().notificationOccurred(.warning)
    }

    @MainActor
    static func failure() {
        UINotificationFeedbackGenerator().notificationOccurred(.error)
    }
}