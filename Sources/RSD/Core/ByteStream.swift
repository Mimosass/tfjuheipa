import Foundation
import Network

// MARK: - 字节流

/// 字节流抽象：配对握手走普通 TCP，隧道内的 RSD/DTX 走 TLS over TCP；
/// 两者读写语义一致，上层协议不必关心底下是哪条。
protocol ByteStream: AnyObject, Sendable {
    /// 返回至多 max 字节；nil 表示对端已关闭。
    func read(max: Int) async throws -> Data?
    func write(_ data: Data) async throws
    func close() async
}

enum StreamError: LocalizedError {
    case closed
    case overflow
    case badReadSize

    var errorDescription: String? {
        switch self {
        case .closed: return "连接已被对端关闭"
        case .overflow: return "配对连接缓冲超过 4 MiB"
        case .badReadSize: return "read(max) 要求正整数"
        }
    }
}

/// 隧道连接每次读写上限 16384 字节，写入需按此切块。
let streamMaxChunk = 16384

/// 带缓冲的读取器：协议层需要按长度精确取字节。
final class BufferedReader {
    private let stream: ByteStream
    private var buffer = Data()

    init(_ stream: ByteStream) {
        self.stream = stream
    }

    var buffered: Int { buffer.count }

    /// 取缓冲区前 N 字节（不清空），用于诊断残留内容。
    func peekBuffered(_ count: Int) -> [UInt8] {
        Array(buffer.prefix(count))
    }

    func readExact(_ count: Int) async throws -> Data {
        guard count >= 0 else { throw StreamError.badReadSize }
        while buffer.count < count {
            guard try await fill() else { throw StreamError.closed }
        }
        let out = buffer.prefix(count)
        buffer.removeFirst(count)
        return Data(out)
    }

    /// 至少读到一个字节就返回，拿不到则返回 nil。
    func readSome() async throws -> Data? {
        if !buffer.isEmpty {
            let out = buffer
            buffer.removeAll(keepingCapacity: true)
            return out
        }
        guard try await fill() else { return nil }
        let out = buffer
        buffer.removeAll(keepingCapacity: true)
        return out
    }

    private func fill() async throws -> Bool {
        guard let chunk = try await stream.read(max: streamMaxChunk), !chunk.isEmpty else { return false }
        guard chunk.count <= streamMaxChunk else { throw StreamError.overflow }
        buffer.append(chunk)
        return true
    }
}

/// 按 streamMaxChunk 切块写入。
func writeAll(_ stream: ByteStream, _ data: Data) async throws {
    var offset = 0
    while offset < data.count {
        let end = min(offset + streamMaxChunk, data.count)
        // 相对索引：data 可能是切片，裸偏移会越界。
        let base = data.startIndex
        try await stream.write(data.subdata(in: base + offset ..< base + end))
        offset = end
    }
}

// MARK: - 普通 TCP

/// 普通 TCP 只承载 RemotePairing 握手；隧道内的 RSD 走 TLS 版本。
final class TCPByteStream: ByteStream, @unchecked Sendable {
    private let queue: DispatchQueue
    private let lock = NSLock()
    private let connection: NWConnection

    /// 已收入但尚未被读取的字节。
    private var buffer = Data()
    /// 等待数据的读者：每个读者携带自己的上限。
    private var waiters: [(max: Int, continuation: CheckedContinuation<Data?, Error>)] = []
    private var closed = false
    private var failure: Error?

    /// 把已建立的连接（例如设备主动连进来的配对连接）包装成字节流。
    static func wrap(_ connection: NWConnection, queue: DispatchQueue) -> TCPByteStream {
        let stream = TCPByteStream(connection: connection, queue: queue)
        stream.beginReceiving()
        return stream
    }

    private init(connection: NWConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    /// 建立连接。timeoutMs 是建立阶段的总期限。
    static func connect(host: String, port: UInt16, timeoutMs: Int = 5000) async throws -> TCPByteStream {
        let parameters = NWParameters.tcp
        if let tcp = parameters.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
        }
        let queue = DispatchQueue(label: "tf-relay.tcp.\(port)")
        let connection = NWConnection(host: .init(host), port: .init(rawValue: port)!, using: parameters)
        let stream = TCPByteStream(connection: connection, queue: queue)

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let box = ResumeOnce(continuation)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    box.finish(.success(()))
                case .failed(let error):
                    box.finish(.failure(error))
                case .waiting(let error):
                    box.finish(.failure(error))
                case .cancelled:
                    box.finish(.failure(StreamError.closed))
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs)) {
                box.finish(.failure(NWError.posix(.ETIMEDOUT)))
            }
        }

        stream.beginReceiving()
        return stream
    }

    // MARK: 接收

    private func beginReceiving() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: streamMaxChunk) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty, self.deliver(data) == false {
                return // 缓冲溢出，已关闭
            }
            if let error {
                self.finish(error)
                return
            }
            if isComplete {
                self.finish(nil)
                return
            }
            self.beginReceiving()
        }
    }

    /// 把新数据交给等待者或追加到缓冲。返回 false 表示已因溢出关闭。
    private func deliver(_ data: Data) -> Bool {
        lock.lock()
        if closed {
            lock.unlock()
            return true
        }

        var remaining = data[...]
        var toResume: [(CheckedContinuation<Data?, Error>, Data)] = []

        while !waiters.isEmpty, !remaining.isEmpty {
            let waiter = waiters.removeFirst()
            let take = min(waiter.max, remaining.count)
            let chunk = Data(remaining.prefix(take))
            remaining = remaining.dropFirst(take)
            toResume.append((waiter.continuation, chunk))
        }

        var overflow = false
        if !remaining.isEmpty {
            if buffer.count + remaining.count > 4 * 1024 * 1024 {
                overflow = true
            } else {
                buffer.append(contentsOf: remaining)
            }
        }
        lock.unlock()

        for (continuation, chunk) in toResume {
            continuation.resume(returning: chunk)
        }

        if overflow {
            finish(StreamError.overflow)
            return false
        }
        return true
    }

    private func finish(_ error: Error?) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        failure = error
        let pending = waiters
        waiters.removeAll()
        lock.unlock()

        for waiter in pending {
            if let error {
                waiter.continuation.resume(throwing: error)
            } else {
                waiter.continuation.resume(returning: nil)
            }
        }
    }

    // MARK: ByteStream

    func read(max: Int) async throws -> Data? {
        guard max > 0 else { throw StreamError.badReadSize }
        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if !buffer.isEmpty {
                let take = min(max, buffer.count)
                let out = Data(buffer.prefix(take))
                buffer.removeFirst(take)
                lock.unlock()
                continuation.resume(returning: out)
                return
            }
            if closed {
                let error = failure
                lock.unlock()
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: nil)
                }
                return
            }
            waiters.append((max: max, continuation: continuation))
            lock.unlock()
        }
    }

    func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
    }

    func close() async {
        finish(nil)
        connection.cancel()
    }
}

/// 保证 continuation 只 resume 一次。
final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
    }

    func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        guard let pending else { return }
        switch result {
        case .success: pending.resume()
        case .failure(let error): pending.resume(throwing: error)
        }
    }
}