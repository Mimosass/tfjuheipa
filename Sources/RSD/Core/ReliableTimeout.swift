import Foundation

/// 给任意 async 操作加可靠超时。
///
/// ## 为什么不能用 withTaskGroup 赛跑
///
/// 在 `withThrowingTaskGroup` 里跑「结果任务 + 定时器任务」、用 `group.next()` 取先完成者、
/// `cancelAll()` 兜底——这个写法**超时永远不生效**：
///
/// - `group.next()` 只返回胜者，但退出 group 闭包时结构化并发会**隐式等待全部子任务结束**；
/// - `cancelAll()` 只发取消信号，对不检查 `Task.isCancelled` 的阻塞调用无效
///   （我们的读最终阻塞在 `ByteStream.read` 的 continuation 上，不理会取消）。
///
/// 于是定时器分支赢了比赛，函数却仍卡到 body 自己跑完。
///
/// ## 正确做法
///
/// - body 放进**非结构化** Task（生命周期不阻塞调用方返回）；
/// - 结果用 Mutex 保存，完成时经 AsyncStream continuation yield + finish 通知；
/// - 包装函数对 stream 做 `for await`，与 deadline 竞争，先到先返回；
/// - 超时分支立即返回，并**显式终止底层连接**，防止遗留任务继续占用 socket 与线程。
///
/// ## 用法
///
/// ```swift
/// let body = try await withReliableTimeout(seconds: 10, onTimeout: { await conn.close() }) {
///     try await blockingWork()
/// }
/// ```
enum ReliableTimeout {

    /// 给一段 async 操作加期限。
    ///
    /// - Parameters:
    ///   - seconds: 期限（秒），必须为正数。
    ///   - onTimeout: 超时或失败时**显式终止底层资源**的回调；不得再 await 任何可能挂起的东西。
    ///   - body: 可能永久阻塞的操作。
    /// - Returns: body 的返回值。
    static func run<T: Sendable>(
        seconds: TimeInterval,
        onTimeout: @escaping @Sendable () async -> Void = {},
        _ body: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        guard seconds.isFinite, seconds > 0 else {
            throw TimeoutError.invalidSeconds(seconds)
        }
        // 防溢出：上限 1 天。
        let nanoseconds = UInt64(min(seconds, 86_400) * 1_000_000_000)

        let box = OutcomeBox<T>()
        let (signals, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(4))

        let workTask = Task {
            do {
                box.setIfAbsent(.success(try await body()))
            } catch {
                box.setIfAbsent(.failure(error))
            }
            continuation.yield(())
            continuation.finish()
        }

        let deadlineTask = Task {
            do {
                try await Task.sleep(nanoseconds: nanoseconds)
            } catch {
                return // 正常完成侧已取胜，定时器被取消
            }
            box.setIfAbsent(.failure(TimeoutError.expired(seconds)))
            continuation.yield(())
            continuation.finish()
        }

        for await _ in signals { break }
        deadlineTask.cancel()
        workTask.cancel()

        guard let result = box.take() else {
            // 走到这里只可能是超时分支先 yield。
            await onTimeout()
            throw TimeoutError.expired(seconds)
        }
        switch result {
        case .success(let value):
            return value
        case .failure(let error):
            await onTimeout()
            throw error
        }
    }

    enum TimeoutError: LocalizedError {
        case invalidSeconds(TimeInterval)
        case expired(TimeInterval)

        var errorDescription: String? {
            switch self {
            case .invalidSeconds(let value):
                return "超时配置无效：\(value) 秒（必须是正数）"
            case .expired(let seconds):
                return "操作超过 \(seconds) 秒未响应，已中止"
            }
        }
    }
}

/// 一次性写入的结果槽：先到先得，避免 double-resume。
private final class OutcomeBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Result<T, Error>?

    func setIfAbsent(_ value: Result<T, Error>) {
        lock.lock()
        defer { lock.unlock() }
        if stored == nil { stored = value }
    }

    func take() -> Result<T, Error>? {
        lock.lock()
        defer { lock.unlock() }
        let value = stored
        stored = nil
        return value
    }
}
