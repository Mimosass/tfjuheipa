import Foundation

/// 构建指纹：让自检卡片能显示当前包是哪一版。
///
/// 排查时多次出现「用户回传的截图仍是旧包」，导致一轮修复白做。
/// 把指纹写进自检第一行，一眼就能确认。
enum BuildFingerprint {
    /// 构建时写入的版本标记；每次改动握手逻辑都应更新。
    /// 用编译期常量而非读取 Info.plist，避免签名后被改写。
    static let revision = "2026-12-12-peerinfo-endstream-1"

    /// 指纹 + 关键修复标记，出现在自检卡片第一行。
    static var summary: String {
        var marks: [String] = []
        if FileManager.default.fileExists(atPath: Bundle.main.bundlePath) {
            marks.append("包已校验")
        }
        return "\(revision)（TLS 1.2 PSK 优先 + TLS 1.3 回落）"
    }
}
