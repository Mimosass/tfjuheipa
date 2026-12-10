import Foundation

// MARK: - HTTP/2 客户端（RemoteXPC 子集）
//
// 1:1 移植自 `src/rsd/core/http2.ts`。
//
// RSD（Remote Service Discovery）隧道里的 XPC 消息要装进 HTTP/2 的 DATA 帧
// 来回传，所以这里自己做帧编解码与流控，不依赖 URLSession（也不可能让
// URLSession 在一条已有的隧道上手工开流）。只实现 RemoteXPC 用得到的子集：
// 空 HEADERS 开流、DATA 传 XPC、SETTINGS/PING/WINDOW_UPDATE 的最小处理。
//
// ## 帧格式（全部大端）
//
//     +0  u24   长度    （只算帧体，不含 9 字节帧头）
//     +3  u8    类型    （见 FrameType）
//     +4  u8    标志位
//     +5  u31   流号    （最高位保留，解析时 & 0x7fffffff）
//     +9  ...   帧体    （长度由 +0 的三个字节给出，最长 1 MiB，见 pump）
//
// 标志位：
//     0x01 END_STREAM   DATA 的结束标志；HEADERS 也用它表示请求体结束
//     0x04 END_HEADERS  HEADERS 里表示「头块就这么多」，这里恒为已结束
//     0x08 PADDED       DATA 带填充，帧体的首字节是填充长度
//     SETTINGS / PING 的 ACK 复用 0x01
//
// ## 连接前导与握手
//
// 连接建立后先写 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`，随后发的第一个帧是
// SETTINGS。收到对端 SETTINGS 后回 ACK；`waitForSettings()` 会一直泵帧，
// 直到对端 SETTINGS 到达。
//
// ## 常量与源文件的对应
//
//     源文件                      Swift
//     PREFACE                 →  HTTP2.preface
//     FRAME_HEADER_LEN        →  HTTP2.frameHeaderLength
//     MAX_FRAME_SIZE          →  HTTP2.maxFrameSize
//     1048576（帧长度上限）     →  HTTP2.maxFrameLength
//     4 * 1024 * 1024（缓冲）    →  HTTP2.maxBufferedPayload
//     FrameType               →  FrameType.Data / .Headers / .RstStream /
//                                .Settings / .Ping / .GoAway / .WindowUpdate
//     Setting（源文件导出）      →  Setting.MaxConcurrentStreams /
//                                Setting.InitialWindowSize
//
// 取消语义：源文件的 `shouldStop: () -> Bool`（部分调用点叫 `cancelled`）在
// Swift 侧是 `@escaping @Sendable () -> Bool`，在 sendDataControlled /
// finishStream / pump / readData 里与源文件相同的位置检查，命中即抛
// `HTTP2Error.cancelled`。长循环里用 `Task.yield()` 让出执行权，对应源文件的
// `setTimeout(resolve, 0)`。
//
// ## 源文件里「未实现 / 最小实现」的部分（保持原样，不擅自补齐）
//
// 1. HPACK 完全不实现。开流只发一个**空** HEADERS（flags = END_HEADERS），
//    从不编码也不解码头块；收到 HEADERS 只用来判 END_STREAM。RemoteXPC 的
//    请求参数本来就塞在 DATA 的 XPC 消息里，不需要 HTTP/2 头字段。
// 2. 没有 CONTINUATION、没有 PRIORITY，也没有 GOAWAY / RST_STREAM 的发送路径。
// 3. 不维护完整流状态机，只有三份集合：
//      pending  收到但还没被 readData 取走的 DATA（按流号分行缓冲）
//      ended    收到过 END_STREAM 的流
//      sentEnd  我们自己发过 END_STREAM 的流
//    「已发 END_STREAM 的流随后被设备 RST_STREAM 回收」按正常结束处理——源文件
//    为 Cryptex 上传特意保留了这条分支。
// 4. SETTINGS 只处理 InitialWindowSize（按增量整体平移所有流的发送窗口）；
//    MaxConcurrentStreams 只是发出去，从不检查并发数（源文件也没有检查）。
// 5. 发送侧只有连接 / 每条流的两级窗口：MAX_FRAME_SIZE 与两级窗口的最小值决定
//    一次能发多少，窗口不够就泵帧等 WINDOW_UPDATE。接收侧收到 DATA（含 padding
//    的字节数）立刻回 WINDOW_UPDATE，不做延迟补窗。
// 6. 只有单一读者：等窗口时泵帧会顺带处理所有流的响应，不并发读原生连接。

// MARK: - 常量

/// SETTINGS 参数编号。源文件 `Setting` 是导出的常量表，这里保留同名成员。
enum Setting {
    /// 同时活跃的流上限。仅发送，从不校验（与源文件一致）。
    static let MaxConcurrentStreams: UInt16 = 0x03
    /// 流级初始发送窗口。
    static let InitialWindowSize: UInt16 = 0x04
}

/// 帧类型。源文件里是模块级常量表，这里保持同名成员。
enum FrameType {
    static let Data: UInt8 = 0x00
    static let Headers: UInt8 = 0x01
    static let RstStream: UInt8 = 0x03
    static let Settings: UInt8 = 0x04
    static let Ping: UInt8 = 0x06
    static let GoAway: UInt8 = 0x07
    static let WindowUpdate: UInt8 = 0x08
}

/// 协议层常量与字节工具。
/// 源文件里的模块级 `const` 在 Swift 里没有名字空间，统一收进 `HTTP2` 以免
/// 与其他移植模块的全局符号撞名。
enum HTTP2 {
    /// 源文件 `PREFACE`：HTTP/2 连接前导（明文 HTTP/2，隧道内不做 TLS ALPN）。
    static let preface = Bytes.utf8("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

    /// 源文件 `FRAME_HEADER_LEN`：帧头 9 字节。
    static let frameHeaderLength = 9

    /// 源文件 `MAX_FRAME_SIZE`：单帧帧体上限，也是发送时的切块粒度。
    static let maxFrameSize = 16384

    /// 源文件 `length > 1048576` 的帧长度上限。
    static let maxFrameLength = 1_048_576

    /// 源文件 `4 * 1024 * 1024`：单条流缓冲的 DATA 上限。
    static let maxBufferedPayload = 4 * 1024 * 1024

    /// 源文件 `u24`：长度字段（3 字节，大端）。
    static func u24(_ value: Int) -> Data {
        Data([
            UInt8((value >> 16) & 0xff),
            UInt8((value >> 8) & 0xff),
            UInt8(value & 0xff),
        ])
    }

    /// 源文件 `u32`：4 字节大端。
    static func u32be(_ value: UInt32) -> Data {
        Data([
            UInt8((value >> 24) & 0xff),
            UInt8((value >> 16) & 0xff),
            UInt8((value >> 8) & 0xff),
            UInt8(value & 0xff),
        ])
    }

    /// 源文件 `frame`：拼 9 字节帧头 + 帧体。
    static func frame(_ type: UInt8, _ flags: UInt8, _ streamId: UInt32, _ body: Data) -> Data {
        var out = Data(capacity: frameHeaderLength + body.count)
        out.append(contentsOf: u24(body.count))
        out.append(type)
        out.append(flags)
        out.append(contentsOf: u32be(streamId))
        out.append(body)
        return out
    }

    /// 源文件用 `DataView(...).getUint32(0, false)` 读大端 32 位；
    /// `Bytes` 里只有 `readU32LE`，所以这里补一个大端读取。
    static func readU32BE(_ data: Data, _ offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { throw ByteReadError.truncated }
        let base = data.startIndex + offset
        return (UInt32(data[base]) << 24)
            | (UInt32(data[base + 1]) << 16)
            | (UInt32(data[base + 2]) << 8)
            | UInt32(data[base + 3])
    }

    /// 对应源文件 `data.subarray(start, end)`，按 Data 的 startIndex 偏移取切片。
    static func slice(_ data: Data, _ start: Int, _ end: Int) -> Data {
        data[data.startIndex + start ..< data.startIndex + end]
    }
}

// MARK: - 错误

/// 源文件抛 `new Error(...)` 的地方统一成协议错误；`StreamClosedError`
/// （流结束 / EOF）单独一个 case，便于调用方区分「流正常结束」与「协议错误」。
enum HTTP2Error: LocalizedError {
    /// 源文件 4 处 `throw new Error("操作已取消")`。
    case cancelled
    /// 协议层错误，消息与源文件逐字一致。
    case protocolViolation(String)
    /// 源文件 `StreamClosedError`：流已结束，或已被设备重置。
    case streamClosed(streamId: UInt32, message: String)

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "操作已取消"
        case .protocolViolation(let message):
            return message
        case .streamClosed(_, let message):
            return message
        }
    }

    /// 是否属于「流已结束」（源文件的 `StreamClosedError`）。
    var isStreamClosed: Bool {
        if case .streamClosed = self { return true }
        return false
    }
}

// MARK: - 帧头

/// 9 字节帧头。源文件在 `pump` 里内联解析，这里抽成 struct 便于内省与自检；
/// 字段与偏移完全对应上面的帧格式。
struct HTTP2FrameHeader {
    let length: Int
    let type: UInt8
    let flags: UInt8
    let streamId: UInt32

    static func parse(_ header: Data) throws -> HTTP2FrameHeader {
        // readExact 已经保证够 9 字节；这里只是防御，正常路径不会命中。
        guard header.count >= HTTP2.frameHeaderLength else {
            throw HTTP2Error.protocolViolation("HTTP/2 帧头长度错误")
        }
        let base = header.startIndex
        let length = (Int(header[base]) << 16) | (Int(header[base + 1]) << 8) | Int(header[base + 2])
        let type = header[base + 3]
        let flags = header[base + 4]
        let streamId = ((UInt32(header[base + 5]) << 24)
            | (UInt32(header[base + 6]) << 16)
            | (UInt32(header[base + 7]) << 8)
            | UInt32(header[base + 8])) & 0x7fff_ffff
        return HTTP2FrameHeader(length: length, type: type, flags: flags, streamId: streamId)
    }
}

// MARK: - 客户端

/// 承载 RemoteXPC 的 HTTP/2 客户端。
///
/// 单读者模型：所有读取都由 `pump()` 驱动，`readData` 只是把对应流已缓冲的
/// DATA 交出去。因此同一个实例不要从多个任务并发调用（与源文件一致）。
final class Http2Client {
    private let stream: ByteStream
    private let shouldStop: @Sendable () -> Bool
    private let reader: BufferedReader

    /// 已泵过的帧数，每 32 帧让出一次执行权。
    private var receivedFrames = 0
    /// 按流号缓冲的 DATA（对齐源文件 `pending`）。
    private var pending: [UInt32: [Data]] = [:]
    /// 收到过 END_STREAM 的流。
    private var ended: Set<UInt32> = []
    /// 我们自己发过 END_STREAM 的流。
    private var sentEnd: Set<UInt32> = []
    /// 每条流的发送窗口。
    private var sendWindows: [UInt32: Int] = [:]
    /// 连接级发送窗口。
    private var connectionWindow = 65535
    /// 流级初始发送窗口（对端 SETTINGS 可改）。
    private var initialWindow = 65535
    /// 是否已收到对端 SETTINGS。
    private var settingsReceived = false

    private init(stream: ByteStream, shouldStop: @escaping @Sendable () -> Bool) {
        self.stream = stream
        self.shouldStop = shouldStop
        self.reader = BufferedReader(stream)
    }

    /// 源文件 `Http2Client.create`：构造客户端并先写连接前导。
    static func create(
        _ stream: ByteStream,
        shouldStop: @escaping @Sendable () -> Bool = { false }
    ) async throws -> Http2Client {
        let client = Http2Client(stream: stream, shouldStop: shouldStop)
        try await writeAll(stream, HTTP2.preface)
        return client
    }

    /// 同义重载：源文件部分调用点把这枚闭包叫 `cancelled`。
    static func create(
        _ stream: ByteStream,
        cancelled: @escaping @Sendable () -> Bool
    ) async throws -> Http2Client {
        try await create(stream, shouldStop: cancelled)
    }

    /// 带 `stream:` 标签的同义重载，供 `create(stream:cancelled:)` 形式的调用点使用。
    static func create(
        stream: ByteStream,
        cancelled: @escaping @Sendable () -> Bool = { false }
    ) async throws -> Http2Client {
        try await create(stream, shouldStop: cancelled)
    }

    // MARK: 发送

    /// 源文件 `sendSettings`：SETTINGS 帧（流 0）。每项 6 字节（u16 id + u32 值）。
    func sendSettings(_ settings: [(UInt16, UInt32)]) async throws {
        var body = Data(capacity: settings.count * 6)
        for (id, value) in settings {
            body.append(UInt8((id >> 8) & 0xff))
            body.append(UInt8(id & 0xff))
            body.append(contentsOf: HTTP2.u32be(value))
        }
        try await writeAll(stream, HTTP2.frame(FrameType.Settings, 0, 0, body))
    }

    /// 源文件 `sendWindowUpdate`：`increment` 是窗口增量，`streamId` 为 0 表示连接级。
    func sendWindowUpdate(_ increment: UInt32, _ streamId: UInt32) async throws {
        try await writeAll(
            stream,
            HTTP2.frame(FrameType.WindowUpdate, 0, streamId, HTTP2.u32be(increment))
        )
    }

    /// 源文件 `openStream`：空 HEADERS + END_HEADERS（不做 HPACK）。
    func openStream(_ streamId: UInt32) async throws {
        if pending[streamId] == nil { pending[streamId] = [] }
        sendWindows[streamId] = initialWindow
        try await writeAll(stream, HTTP2.frame(FrameType.Headers, 0x04, streamId, Data()))
    }

    /// 源文件 `sendData`：不查窗口、不查取消，只按 MAX_FRAME_SIZE 切块发送。
    /// （握手/小请求走这里；大上传走 `sendDataControlled`。）
    func sendData(_ payload: Data, streamId: UInt32) async throws {
        if payload.isEmpty {
            try await writeAll(stream, HTTP2.frame(FrameType.Data, 0, streamId, payload))
            return
        }
        var offset = 0
        while offset < payload.count {
            let end = min(offset + HTTP2.maxFrameSize, payload.count)
            let chunk = HTTP2.slice(payload, offset, end)
            try await writeAll(stream, HTTP2.frame(FrameType.Data, 0, streamId, chunk))
            consumeWindow(streamId, chunk.count)
            offset += HTTP2.maxFrameSize
        }
    }

    /// 源文件 `sendDataControlled`：DATA 计入两级窗口，窗口不足时泵帧等
    /// WINDOW_UPDATE，并汇报进度。
    func sendDataControlled(
        _ payload: Data,
        streamId: UInt32,
        progress: (Int) -> Void = { _ in }
    ) async throws {
        var offset = 0
        while offset < payload.count {
            if shouldStop() { throw HTTP2Error.cancelled }
            if sentEnd.contains(streamId) || ended.contains(streamId) {
                throw HTTP2Error.streamClosed(
                    streamId: streamId,
                    message: "HTTP/2 流 \(streamId) 已结束"
                )
            }
            let budget = min(
                HTTP2.maxFrameSize,
                connectionWindow,
                sendWindows[streamId] ?? initialWindow
            )
            if budget <= 0 {
                try await pump()
                continue
            }
            let size = min(budget, payload.count - offset)
            try await writeAll(
                stream,
                HTTP2.frame(
                    FrameType.Data,
                    0,
                    streamId,
                    HTTP2.slice(payload, offset, offset + size)
                )
            )
            consumeWindow(streamId, size)
            offset += size
            progress(offset)
            // 原生 write 也可能同步完成，长上传不能饿死取消与超时定时器。
            if offset % (HTTP2.maxFrameSize * 32) < size { await Task.yield() }
        }
    }

    /// 源文件 `finishStream`：DATA + END_STREAM（空帧体），并清掉该流缓冲。
    func finishStream(_ streamId: UInt32) async throws {
        if shouldStop() { throw HTTP2Error.cancelled }
        try await writeAll(stream, HTTP2.frame(FrameType.Data, 0x01, streamId, Data()))
        sentEnd.insert(streamId)
        pending[streamId] = nil
    }

    /// 源文件 `waitForSettings`：泵帧直到收到对端 SETTINGS。
    func waitForSettings() async throws {
        while !settingsReceived {
            try await pump()
        }
    }

    // MARK: 接收

    /// 源文件 `receiveSettings`：校验帧形，处理 InitialWindowSize，回 ACK。
    private func receiveSettings(_ streamId: UInt32, _ flags: UInt8, _ body: Data) async throws {
        let ack = (flags & 0x01) != 0
        if streamId != 0 || (ack ? !body.isEmpty : body.count % 6 != 0) {
            throw HTTP2Error.protocolViolation("HTTP/2 SETTINGS 帧格式错误")
        }
        if ack { return }
        var offset = 0
        while offset < body.count {
            let id = try Bytes.readU16BE(body, offset)
            if id == Setting.InitialWindowSize {
                let value = try HTTP2.readU32BE(body, offset + 2)
                if value > 0x7fff_ffff {
                    throw HTTP2Error.protocolViolation("HTTP/2 初始窗口超限")
                }
                let delta = Int(value) - initialWindow
                for key in Array(sendWindows.keys) {
                    sendWindows[key] = (sendWindows[key] ?? initialWindow) + delta
                }
                initialWindow = Int(value)
            }
            offset += 6
        }
        settingsReceived = true
        try await writeAll(stream, HTTP2.frame(FrameType.Settings, 0x01, 0, Data()))
    }

    /// 源文件 `receivePing`：校验帧形，非 ACK 时原样回 ACK。
    private func receivePing(_ streamId: UInt32, _ flags: UInt8, _ body: Data) async throws {
        if streamId != 0 || body.count != 8 {
            throw HTTP2Error.protocolViolation("HTTP/2 PING 帧格式错误")
        }
        if (flags & 0x01) != 0 { return }
        try await writeAll(stream, HTTP2.frame(FrameType.Ping, 0x01, 0, body))
    }

    /// 源文件 `dataPayload`：去掉 PADDED 的填充字节。
    private func dataPayload(_ flags: UInt8, _ body: Data) throws -> Data {
        if (flags & 0x08) == 0 { return body }
        guard let padding = body.first.map({ Int($0) }), padding < body.count else {
            throw HTTP2Error.protocolViolation("HTTP/2 DATA padding 长度错误")
        }
        return HTTP2.slice(body, 1, body.count - padding)
    }

    /// 源文件 `queuePayload`：把 DATA 收进该流缓冲，总量超过 4 MiB 报错。
    private func queuePayload(_ streamId: UInt32, _ payload: Data) throws {
        guard var list = pending[streamId], !payload.isEmpty else { return }
        let buffered = list.reduce(0) { $0 + $1.count }
        if buffered + payload.count > HTTP2.maxBufferedPayload {
            throw HTTP2Error.protocolViolation("HTTP/2 缓冲过大")
        }
        list.append(payload)
        pending[streamId] = list
    }

    /// 源文件 `receiveData`：校验流号/状态，入缓冲，处理 END_STREAM，
    /// 并按帧体（含 padding）补连接级与流级窗口。
    private func receiveData(_ streamId: UInt32, _ flags: UInt8, _ body: Data) async throws {
        if streamId == 0 {
            throw HTTP2Error.protocolViolation("HTTP/2 DATA 不能使用流 0")
        }
        if ended.contains(streamId) {
            throw HTTP2Error.protocolViolation("HTTP/2 流 \(streamId) 结束后仍收到 DATA")
        }
        try queuePayload(streamId, dataPayload(flags, body))
        if (flags & 0x01) != 0 { ended.insert(streamId) }
        // 流控包含 padding；END_STREAM 后仍补连接窗口，避免影响其他流。
        if body.isEmpty { return }
        try await sendWindowUpdate(UInt32(body.count), 0)
        try await sendWindowUpdate(UInt32(body.count), streamId)
    }

    /// 源文件 `receiveWindow`：WINDOW_UPDATE 的增量校验与两级窗口累加。
    private func receiveWindow(_ streamId: UInt32, _ body: Data) throws {
        if body.count != 4 {
            throw HTTP2Error.protocolViolation("HTTP/2 WINDOW_UPDATE 帧格式错误")
        }
        let increment = Int(try HTTP2.readU32BE(body, 0) & 0x7fff_ffff)
        if increment == 0 {
            throw HTTP2Error.protocolViolation("HTTP/2 窗口增量不能为 0")
        }
        let current: Int? = streamId == 0 ? connectionWindow : sendWindows[streamId]
        guard let current else { return }
        if current + increment > 0x7fff_ffff {
            throw HTTP2Error.protocolViolation("HTTP/2 发送窗口超限")
        }
        if streamId == 0 {
            connectionWindow += increment
        } else {
            sendWindows[streamId] = current + increment
        }
    }

    /// 源文件 `receiveHeaders`：不做 HPACK，只用 END_STREAM 更新流状态。
    private func receiveHeaders(_ streamId: UInt32, _ flags: UInt8) throws {
        if streamId == 0 {
            throw HTTP2Error.protocolViolation("HTTP/2 HEADERS 不能使用流 0")
        }
        if (flags & 0x01) != 0 { ended.insert(streamId) }
    }

    /// 源文件 `pump`：读一帧并按类型分派。未知类型静默忽略。
    private func pump() async throws {
        // 等待已有缓冲数据只会继续调度微任务，因此需要定期让出执行权，
        // 使原生事件、取消信号和操作超时能够执行。
        receivedFrames += 1
        if receivedFrames % 32 == 0 { await Task.yield() }
        if shouldStop() { throw HTTP2Error.cancelled }

        let headerBytes = try await reader.readExact(HTTP2.frameHeaderLength)
        let header = try HTTP2FrameHeader.parse(headerBytes)
        if header.length > HTTP2.maxFrameLength {
            throw HTTP2Error.protocolViolation("HTTP/2 帧过大")
        }
        let body: Data
        if header.length > 0 {
            body = try await reader.readExact(header.length)
        } else {
            body = Data()
        }

        if header.type == FrameType.Settings {
            try await receiveSettings(header.streamId, header.flags, body)
            return
        }
        if header.type == FrameType.Ping {
            try await receivePing(header.streamId, header.flags, body)
            return
        }
        if header.type == FrameType.Data {
            try await receiveData(header.streamId, header.flags, body)
            return
        }
        if header.type == FrameType.Headers {
            try receiveHeaders(header.streamId, header.flags)
            return
        }
        if header.type == FrameType.WindowUpdate {
            try receiveWindow(header.streamId, body)
            return
        }
        if header.type == FrameType.GoAway {
            let reason = body.count > 8 ? Bytes.fromUtf8(Data(body.dropFirst(8))) : ""
            throw HTTP2Error.protocolViolation(
                "设备关闭了 HTTP/2 连接\(reason.isEmpty ? "" : "：\(reason)")"
            )
        }
        if header.type == FrameType.RstStream {
            // 设备可在文件 END_STREAM 后收回传输流，控制/回复流仍必须正常处理错误。
            if sentEnd.contains(header.streamId) { return }
            throw HTTP2Error.protocolViolation("设备重置了流 \(header.streamId)")
        }
    }

    // MARK: 读取

    /// 源文件 `readData`：先交付缓冲的 DATA；流 END_STREAM 且缓冲耗尽后抛 EOF。
    func readData(_ streamId: UInt32) async throws -> Data {
        while true {
            if shouldStop() { throw HTTP2Error.cancelled }
            if var list = pending[streamId], !list.isEmpty {
                let head = list.removeFirst()
                pending[streamId] = list
                return head
            }
            if ended.contains(streamId) {
                throw HTTP2Error.streamClosed(
                    streamId: streamId,
                    message: "HTTP/2 流 \(streamId) 已结束（END_STREAM）"
                )
            }
            try await pump()
        }
    }

    // MARK: 流控

    /// 源文件 `consumeWindow`：两级发送窗口同时扣减。
    private func consumeWindow(_ streamId: UInt32, _ length: Int) {
        connectionWindow -= length
        sendWindows[streamId] = (sendWindows[streamId] ?? initialWindow) - length
    }
}
