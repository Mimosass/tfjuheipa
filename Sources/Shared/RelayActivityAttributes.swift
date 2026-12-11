import ActivityKit
import Foundation

/// 实时活动的共享属性：App 写入状态，Widget 扩展渲染。
///
/// 放在 Sources/Shared 并同时加入两个 target —— 两侧必须用同一份定义，
/// 否则 ActivityKit 会在运行时因类型不一致而无法配对。
public struct RelayActivityAttributes: ActivityAttributes {
    /// 实时变化的部分。
    public struct ContentState: Codable, Hashable {
        /// 当前阶段。
        public var stage: Stage
        /// 岛上显示的一句话。
        public var message: String
        /// 已完成字节（仅下载/上传阶段有意义）。
        public var completedBytes: Int64?
        /// 总字节。
        public var totalBytes: Int64?

        public init(
            stage: Stage,
            message: String,
            completedBytes: Int64? = nil,
            totalBytes: Int64? = nil
        ) {
            self.stage = stage
            self.message = message
            self.completedBytes = completedBytes
            self.totalBytes = totalBytes
        }

        /// 进度 0...1；无法计算时为 nil（岛上不显示进度条）。
        public var fraction: Double? {
            guard let completedBytes, let totalBytes, totalBytes > 0 else { return nil }
            return min(1, max(0, Double(completedBytes) / Double(totalBytes)))
        }
    }

    /// 阶段。顺序即链路顺序。
    public enum Stage: String, Codable, Hashable, CaseIterable {
        case pairing
        case verifying
        case connecting
        case preparingImage
        case downloading
        case signing
        case uploading
        case mounting
        case launching
        case done
        case failed

        /// 短标题，用于岛上最窄的呈现。
        public var shortTitle: String {
            switch self {
            case .pairing: return "等待配对"
            case .verifying: return "验证配对"
            case .connecting: return "建立隧道"
            case .preparingImage: return "准备镜像"
            case .downloading: return "下载镜像"
            case .signing: return "签名镜像"
            case .uploading: return "上传镜像"
            case .mounting: return "挂载镜像"
            case .launching: return "启动中"
            case .done: return "已完成"
            case .failed: return "失败"
            }
        }

        /// SF Symbol。
        public var symbol: String {
            switch self {
            case .pairing: return "person.badge.key"
            case .verifying: return "checkmark.shield"
            case .connecting: return "network"
            case .preparingImage: return "shippingbox"
            case .downloading: return "arrow.down.circle"
            case .signing: return "signature"
            case .uploading: return "arrow.up.circle"
            case .mounting: return "internaldrive"
            case .launching: return "paperplane.fill"
            case .done: return "checkmark.circle.fill"
            case .failed: return "xmark.octagon.fill"
            }
        }

        /// 是否属于「进行中」，用于决定是否显示进度指示。
        public var isInFlight: Bool {
            switch self {
            case .done, .failed: return false
            default: return true
            }
        }
    }

    /// 活动开始时固定的值：本次任务的目标。
    public var goal: String

    public init(goal: String) {
        self.goal = goal
    }
}
