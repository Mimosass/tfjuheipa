import Foundation

/// 隧道内的最小 TCP/IPv6 栈：只支持**单条** TCP 连接。
///
/// ## 为什么需要
///
/// `createTcpListener` 分配的端口是隧道**传输层**入口。CDTunnel 握手成功后，
/// 这条 TCP 上跑的是**裸 IPv6 数据包**（实测：设备回包首字节 `0x60`，高 4 位
/// 是 IPv6 版本号 6）。RSD 服务在隧道内的 IPv6 地址上：
///
/// ```
/// address       = fd37:f212:672d::2   我方隧道地址
/// serverAddress = fd37:f212:672d::1   设备侧地址
/// serverRSDPort = 54358               RSD 服务端口（RemoteXPC 在这里跑）
/// ```
///
/// 参考实现用 `pmd-pytcp`（通用用户态栈）。这里只实现一条连接所需的最小子集：
/// IPv6 头解析/构造、TCP 三次握手、ESTABLISHED 收发、FIN/RST。
///
/// ## 有意不实现
///
/// - **重传**：隧道是本机回环，丢包率极低；丢包直接失败让上层重试整个流程。
/// - **多连接 / listen**：只需要连 `serverRSDPort` 一条。
/// - **IPv6 扩展头**：设备发的是固定 40 字节头 + TCP。
/// - **IPv6 分片**：MTU 16000，不分片。
/// - **窗口缩放与拥塞控制**：局域网内固定窗口即可。
///
/// ## 线格式
///
/// IPv6 头（40 字节，RFC 8200 §3）：
/// ```
/// 0                   1                   2                   3
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |Version| Traffic Class |           Flow Label                  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |         Payload Length        |  Next Header  |   Hop Limit   |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// +                         Source Address                        +
/// |                         (128 bits)                            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// +                      Destination Address                      +
/// |                         (128 bits)                            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// TCP 头（RFC 9293 §3.1）：`srcPort(2) dstPort(2) seq(4) ack(4) offset+flags(2)
/// window(2) checksum(2) urgent(2)` + 可选数据。
final class TunnelTCPStack {

    // MARK: - 错误

    enum Failure: LocalizedError {
        case notIPv6(UInt8)
        case badIPv6Header(String)
        case notTCP(UInt8)
        case truncated(String)
        case badChecksum(String)
        case unexpectedSource(String)
        case unexpectedPort(UInt16)
        case connectionRefused(String)
        case connectionReset(String)
        case streamClosed(String)
        case handshakeFailed(String)
        case timeout(String)

        var errorDescription: String? {
            switch self {
            case .notIPv6(let version):
                return "隧道内收到 IPv\(version) 数据包，只支持 IPv6"
            case .badIPv6Header(let detail):
                return "IPv6 头不合法：\(detail)"
            case .notTCP(let next):
                return "IPv6 下一头部是 \(next)，只支持 TCP(6)"
            case .truncated(let detail):
                return "隧道报文被截断：\(detail)"
            case .badChecksum(let detail):
                return "TCP 校验和不符：\(detail)"
            case .unexpectedSource(let address):
                return "收到来自 \(address) 的包，期望设备地址"
            case .unexpectedPort(let port):
                return "收到端口 \(port) 的包，期望 RSD 端口"
            case .connectionRefused(let detail):
                return "设备拒绝连接（RST）：\(detail)"
            case .connectionReset(let detail):
                return "连接被重置：\(detail)"
            case .streamClosed(let phase):
                return "隧道在\(phase)期间关闭"
            case .handshakeFailed(let detail):
                return "TCP 握手失败：\(detail)"
            case .timeout(let phase):
                return "TCP \(phase)超时"
            }
        }
    }

    // MARK: - 常量

    private static let ipv6HeaderSize = 40
    private static let tcpHeaderMinSize = 20
    /// 下一头部：TCP。
    private static let nextHeaderTCP: UInt8 = 6
    private static let hopLimit: UInt8 = 64

    /// TCP 标志位（RFC 9293 §3.1）。
    private struct Flags {
        static let fin: UInt8 = 0x01
        static let syn: UInt8 = 0x02
        static let rst: UInt8 = 0x04
        static let psh: UInt8 = 0x08
        static let ack: UInt8 = 0x10
    }

    /// 单段最大载荷：MTU 16000 减去两个头，留出余量。
    private static let maxSegment = 16_000 - ipv6HeaderSize - tcpHeaderMinSize - 64

    /// 接收窗口。局域网内足够大，避免频繁的窗口更新。
    private static let receiveWindow: UInt16 = 65_535

    // MARK: - 配置

    struct Configuration {
        /// 我方隧道地址（CDTunnel 响应的 `clientParameters.address`）。
        var localAddress: String
        /// 设备侧地址（CDTunnel 响应的 `serverAddress`）。
        var remoteAddress: String
        /// 目标端口（CDTunnel 响应的 `serverRSDPort`）。
        var remotePort: UInt16
        /// 我方源端口。
        var localPort: UInt16 = 49_152
        /// 单次等待期限（秒）。
        var timeout: TimeInterval = 10
    }

    // MARK: - 状态

    private let stream: ByteStream
    private let reader: BufferedReader
    private let configuration: Configuration

    private let localAddressBytes: Data
    private let remoteAddressBytes: Data

    private let lock = NSLock()
    private var sequence: UInt32 = 0
    private var acknowledge: UInt32 = 0
    private var peerWindow: UInt16 = 65_535
    private var established = false
    private var closed = false

    /// 接收缓冲（乱序包暂不处理，按到达顺序累积）。
    private var receiveBuffer = Data()

    // MARK: - 初始化

    init(stream: ByteStream, configuration: Configuration) throws {
        self.stream = stream
        self.reader = BufferedReader(stream)
        self.configuration = configuration
        self.localAddressBytes = try Self.parseIPv6(configuration.localAddress)
        self.remoteAddressBytes = try Self.parseIPv6(configuration.remoteAddress)
        self.sequence = UInt32.random(in: 0 ..< UInt32.max)
    }

    var isEstablished: Bool {
        lock.lock(); defer { lock.unlock() }
        return established
    }

    // MARK: - ByteStream 适配

    /// 供上层当作流使用的读取入口（转发到 readApplicationData）。
    func readStream(max: Int) async throws -> Data? {
        try await readApplicationData(max: max)
    }

    /// 供上层当作流使用的写入入口（转发到 writeApplicationData）。
    func writeStream(_ data: Data) async throws {
        try await writeApplicationData(data)
    }

    // MARK: - 连接

    /// TCP 三次握手：SYN → SYN+ACK → ACK。
    func connect() async throws {
        // 1. 发 SYN
        let syn = buildTCPPacket(flags: Flags.syn, sequence: sequence, acknowledge: 0, payload: Data())
        try await sendIPv6(syn)

        // 2. 等 SYN+ACK
        let deadline = Date().addingTimeInterval(configuration.timeout)
        while Date() < deadline {
            let packet = try await readPacket()
            guard packet.isTCP else {
                // 非 TCP（ICMPv6 等）忽略。
                continue
            }
            if packet.flags & Flags.rst != 0 {
                throw Failure.connectionRefused("握手期间收到 RST")
            }
            guard packet.flags & Flags.syn != 0, packet.flags & Flags.ack != 0 else {
                continue
            }
            guard packet.acknowledge == sequence &+ 1 else {
                continue
            }
            // 3. 记录对端序列号并发 ACK
            lock.lock()
            acknowledge = packet.sequence &+ 1
            sequence = sequence &+ 1
            peerWindow = packet.window
            established = true
            lock.unlock()

            let ack = buildTCPPacket(
                flags: Flags.ack,
                sequence: sequence,
                acknowledge: acknowledge,
                payload: Data()
            )
            try await sendIPv6(ack)
            return
        }
        throw Failure.handshakeFailed("等待 SYN+ACK 超时")
    }

    // MARK: - 收发

    /// 发送应用数据（自动分片到 MSS 以内）。
    func writeApplicationData(_ data: Data) async throws {
        guard isEstablished else { throw Failure.streamClosed("写入前") }
        var offset = 0
        while offset < data.count {
            let end = min(offset + Self.maxSegment, data.count)
            let chunk = data.subdata(in: data.startIndex + offset ..< data.startIndex + end)
            lock.lock()
            let seq = sequence
            sequence = sequence &+ UInt32(chunk.count)
            lock.unlock()
            let packet = buildTCPPacket(
                flags: Flags.ack | Flags.psh,
                sequence: seq,
                acknowledge: acknowledge,
                payload: chunk
            )
            try await sendIPv6(packet)
            offset = end
        }
    }

    /// 读取应用数据。返回 nil 表示对端已关闭。
    func readApplicationData(max: Int = 65_536) async throws -> Data? {
        while true {
            // 缓冲里已有数据就直接给。
            lock.lock()
            if !receiveBuffer.isEmpty {
                let take = min(max, receiveBuffer.count)
                let out = receiveBuffer.prefix(take)
                receiveBuffer.removeFirst(take)
                lock.unlock()
                return Data(out)
            }
            let isClosed = closed
            lock.unlock()
            if isClosed { return nil }

            let packet = try await readPacket()
            guard packet.isTCP else { continue }

            if packet.flags & Flags.rst != 0 {
                throw Failure.connectionReset("读取期间收到 RST")
            }

            // 确认收到的数据。
            var ackNeeded = false
            if !packet.payload.isEmpty {
                lock.lock()
                // 只接受落在期望序列号上的数据；乱序包直接丢弃并回 ACK。
                if packet.sequence == acknowledge {
                    receiveBuffer.append(packet.payload)
                    acknowledge = packet.sequence &+ UInt32(packet.payload.count)
                }
                ackNeeded = true
                lock.unlock()
            }

            if packet.flags & Flags.fin != 0 {
                lock.lock()
                acknowledge = packet.sequence &+ UInt32(packet.payload.count) &+ 1
                closed = true
                lock.unlock()
                ackNeeded = true
            }

            if ackNeeded {
                lock.lock()
                let seq = sequence
                let ack = acknowledge
                lock.unlock()
                let ackPacket = buildTCPPacket(
                    flags: Flags.ack,
                    sequence: seq,
                    acknowledge: ack,
                    payload: Data()
                )
                try? await sendIPv6(ackPacket)
            }
        }
    }

    /// 关闭连接：发 FIN。
    func close() async {
        lock.lock()
        guard established, !closed else { lock.unlock(); return }
        let seq = sequence
        sequence = sequence &+ 1
        lock.unlock()
        let fin = buildTCPPacket(flags: Flags.fin | Flags.ack, sequence: seq, acknowledge: acknowledge, payload: Data())
        try? await sendIPv6(fin)
    }

    // MARK: - 收包

    private struct InboundPacket {
        let isTCP: Bool
        let sourceAddress: Data
        let flags: UInt8
        let sequence: UInt32
        let acknowledge: UInt32
        let window: UInt16
        let payload: Data
    }

    /// 读一个完整 IPv6 包。
    ///
    /// 隧道上的封装：`IPv6 头(40) || payload`，payload 长度由头的 `Payload Length` 字段给出
    /// （参考实现 `sock_read_task`）。
    private func readPacket() async throws -> InboundPacket {
        let header = try await reader.readExact(Self.ipv6HeaderSize)
        let headerBytes = [UInt8](header)

        let version = headerBytes[0] >> 4
        guard version == 6 else { throw Failure.notIPv6(version) }

        let payloadLength = Int(headerBytes[4]) << 8 | Int(headerBytes[5])
        let nextHeader = headerBytes[6]
        guard payloadLength <= 65_535 else {
            throw Failure.badIPv6Header("载荷长度 \(payloadLength) 越界")
        }

        let payload = payloadLength == 0 ? Data() : try await reader.readExact(payloadLength)
        let sourceAddress = Data(headerBytes[8 ..< 24])

        guard nextHeader == Self.nextHeaderTCP else {
            // ICMPv6 等：不是 TCP，返回空包让调用方忽略。
            return InboundPacket(
                isTCP: false, sourceAddress: sourceAddress, flags: 0,
                sequence: 0, acknowledge: 0, window: 0, payload: Data()
            )
        }

        guard sourceAddress == remoteAddressBytes else {
            throw Failure.unexpectedSource(Self.formatIPv6(sourceAddress))
        }

        guard payload.count >= Self.tcpHeaderMinSize else {
            throw Failure.truncated("TCP 头只有 \(payload.count) 字节")
        }
        let tcp = [UInt8](payload)
        let sourcePort = UInt16(tcp[0]) << 8 | UInt16(tcp[1])
        let destinationPort = UInt16(tcp[2]) << 8 | UInt16(tcp[3])
        guard sourcePort == configuration.remotePort else {
            throw Failure.unexpectedPort(sourcePort)
        }
        guard destinationPort == configuration.localPort else {
            throw Failure.unexpectedPort(destinationPort)
        }

        let seq = Self.u32(tcp, 4)
        let ack = Self.u32(tcp, 8)
        let dataOffset = Int(tcp[12]) >> 4
        let flags = tcp[13]
        let window = UInt16(tcp[14]) << 8 | UInt16(tcp[15])

        let headerLength = dataOffset * 4
        guard headerLength >= Self.tcpHeaderMinSize, headerLength <= payload.count else {
            throw Failure.truncated("TCP 数据偏移 \(dataOffset) 非法")
        }

        let body = payload.subdata(in: payload.startIndex + headerLength ..< payload.endIndex)

        return InboundPacket(
            isTCP: true,
            sourceAddress: sourceAddress,
            flags: flags,
            sequence: seq,
            acknowledge: ack,
            window: window,
            payload: body
        )
    }

    // MARK: - 发包

    /// 构造并发送一个 IPv6 包。
    private func sendIPv6(_ tcpPacket: Data) async throws {
        var packet = Data()
        packet.reserveCapacity(Self.ipv6HeaderSize + tcpPacket.count)

        // Version(4) | Traffic Class(8) | Flow Label(20) = 0x60000000
        packet.append(contentsOf: [0x60, 0x00, 0x00, 0x00])
        // Payload Length
        packet.append(UInt8(truncatingIfNeeded: tcpPacket.count >> 8))
        packet.append(UInt8(truncatingIfNeeded: tcpPacket.count))
        packet.append(Self.nextHeaderTCP)
        packet.append(Self.hopLimit)
        packet.append(localAddressBytes)
        packet.append(remoteAddressBytes)
        packet.append(tcpPacket)

        try await writeAll(stream, packet)
    }

    /// 构造 TCP 段（含校验和）。
    private func buildTCPPacket(
        flags: UInt8,
        sequence: UInt32,
        acknowledge: UInt32,
        payload: Data
    ) -> Data {
        var tcp = Data()
        tcp.reserveCapacity(Self.tcpHeaderMinSize + payload.count)

        tcp.append(UInt8(truncatingIfNeeded: configuration.localPort >> 8))
        tcp.append(UInt8(truncatingIfNeeded: configuration.localPort))
        tcp.append(UInt8(truncatingIfNeeded: configuration.remotePort >> 8))
        tcp.append(UInt8(truncatingIfNeeded: configuration.remotePort))
        tcp.append(contentsOf: Self.u32Bytes(sequence))
        tcp.append(contentsOf: Self.u32Bytes(acknowledge))
        // 数据偏移 5（20 字节头，无选项）<< 4
        tcp.append(0x50)
        tcp.append(flags)
        tcp.append(UInt8(truncatingIfNeeded: Self.receiveWindow >> 8))
        tcp.append(UInt8(truncatingIfNeeded: Self.receiveWindow))
        // 校验和先留空，算完再填。
        tcp.append(contentsOf: [0x00, 0x00])
        // 紧急指针
        tcp.append(contentsOf: [0x00, 0x00])
        tcp.append(payload)

        let checksum = Self.tcpChecksum(
            source: localAddressBytes,
            destination: remoteAddressBytes,
            segment: tcp
        )
        tcp[tcp.startIndex + 16] = UInt8(truncatingIfNeeded: checksum >> 8)
        tcp[tcp.startIndex + 17] = UInt8(truncatingIfNeeded: checksum)
        return tcp
    }

    // MARK: - 校验和

    /// TCP 校验和：IPv6 伪首部 + TCP 段（RFC 8200 §8.1）。
    ///
    /// 伪首部：`src(16) || dst(16) || length(4) || zeros(3) || nextHeader(1)`。
    /// 一补码求和后取反。
    static func tcpChecksum(source: Data, destination: Data, segment: Data) -> UInt16 {
        var sum: UInt32 = 0

        func add(_ data: Data) {
            var index = data.startIndex
            while index + 1 < data.endIndex {
                sum += UInt32(data[index]) << 8 | UInt32(data[index + 1])
                index += 2
            }
            // 奇数长度：末尾补一个零字节。
            if index < data.endIndex {
                sum += UInt32(data[index]) << 8
            }
        }

        add(source)
        add(destination)

        // 长度（32 位）+ 3 字节零 + 下一头部。
        let length = UInt32(segment.count)
        sum += (length >> 16) & 0xFFFF
        sum += length & 0xFFFF
        sum += UInt32(Self.nextHeaderTCP)

        add(segment)

        // 折叠进 16 位。
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(truncatingIfNeeded: sum)
    }

    // MARK: - 地址工具

    /// 解析 IPv6 地址文本（含 `::` 压缩）。
    static func parseIPv6(_ text: String) throws -> Data {
        var trimmed = text.trimmingCharacters(in: .whitespaces)
        // URL 形式带方括号。
        if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
            trimmed = String(trimmed.dropFirst().dropLast())
        }
        // 去掉可能的 %zone 后缀。
        if let percent = trimmed.firstIndex(of: "%") {
            trimmed = String(trimmed[trimmed.startIndex ..< percent])
        }
        guard !trimmed.isEmpty else { throw Failure.badIPv6Header("空地址") }

        var head: [UInt16] = []
        var tail: [UInt16] = []
        var sawDoubleColon = false
        var current = ""

        func flush(_ text: String) throws {
            guard !text.isEmpty else { return }
            guard let value = UInt16(text, radix: 16) else {
                throw Failure.badIPv6Header("无法解析分段 \(text)")
            }
            if sawDoubleColon { tail.append(value) } else { head.append(value) }
        }

        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let character = trimmed[index]
            if character == ":" {
                try flush(current)
                current = ""
                let next = trimmed.index(after: index)
                if next < trimmed.endIndex, trimmed[next] == ":" {
                    sawDoubleColon = true
                    index = next
                }
            } else {
                current.append(character)
            }
            index = trimmed.index(after: index)
        }
        try flush(current)

        let total = head.count + tail.count
        guard total <= 8 else {
            throw Failure.badIPv6Header("分段数 \(total) 超过 8")
        }
        if !sawDoubleColon, total != 8 {
            throw Failure.badIPv6Header("没有 :: 但只有 \(total) 个分段")
        }

        let zeros = 8 - total
        let groups = head + Array(repeating: UInt16(0), count: zeros) + tail
        var out = Data()
        out.reserveCapacity(16)
        for group in groups {
            out.append(UInt8(truncatingIfNeeded: group >> 8))
            out.append(UInt8(truncatingIfNeeded: group))
        }
        return out
    }

    /// 把 16 字节地址格式化成文本（诊断用）。
    static func formatIPv6(_ bytes: Data) -> String {
        guard bytes.count == 16 else { return "?" }
        var groups: [String] = []
        for index in stride(from: 0, to: 16, by: 2) {
            let value = UInt16(bytes[bytes.startIndex + index]) << 8
                | UInt16(bytes[bytes.startIndex + index + 1])
            groups.append(String(format: "%x", value))
        }
        return groups.joined(separator: ":")
    }

    private static func u32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    private static func u32Bytes(_ value: UInt32) -> [UInt8] {
        [
            UInt8(truncatingIfNeeded: value >> 24),
            UInt8(truncatingIfNeeded: value >> 16),
            UInt8(truncatingIfNeeded: value >> 8),
            UInt8(truncatingIfNeeded: value)
        ]
    }
}

/// 把 TunnelTCPStack 当作 ByteStream 使用，供 RemoteXPC 层复用。
final class TunnelTCPStream: ByteStream, @unchecked Sendable {
    private let stack: TunnelTCPStack

    init(stack: TunnelTCPStack) {
        self.stack = stack
    }

    func read(max: Int) async throws -> Data? {
        try await stack.readStream(max: max)
    }

    func write(_ data: Data) async throws {
        try await stack.writeStream(data)
    }

    func close() async {
        await stack.close()
    }
}
