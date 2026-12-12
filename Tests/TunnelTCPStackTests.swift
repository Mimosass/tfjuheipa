import XCTest
@testable import TFRelay

/// 隧道内最小 TCP/IPv6 栈的测试。
///
/// 真机实测：CDTunnel 握手成功后，隧道上跑的是裸 IPv6 数据包
/// （首字节 0x60，高 4 位是 IPv6 版本号）。RSD 服务在隧道内的
/// IPv6 地址上：`address=fd37:f212:672d::2`、`serverAddress=fd37:f212:672d::1`、
/// `serverRSDPort=54358`。
final class TunnelTCPStackTests: XCTestCase {

    // MARK: - IPv6 地址解析

    func testParseFullAddress() throws {
        let bytes = try TunnelTCPStack.parseIPv6("fd37:f212:672d:0000:0000:0000:0000:0002")
        XCTAssertEqual(bytes.count, 16)
        XCTAssertEqual(bytes[0], 0xfd)
        XCTAssertEqual(bytes[1], 0x37)
        XCTAssertEqual(bytes[14], 0x00)
        XCTAssertEqual(bytes[15], 0x02)
    }

    /// `::` 压缩必须正确展开。
    func testParseCompressedAddress() throws {
        let bytes = try TunnelTCPStack.parseIPv6("fd37:f212:672d::2")
        XCTAssertEqual(bytes.count, 16)
        XCTAssertEqual(bytes[0], 0xfd)
        XCTAssertEqual(bytes[5], 0x2d)
        // 中间 5 个分组（10 字节）必须是零。
        for index in 6 ..< 14 {
            XCTAssertEqual(bytes[index], 0, "字节 \(index) 应为 0")
        }
        XCTAssertEqual(bytes[15], 0x02)
    }

    func testParseLoopback() throws {
        let bytes = try TunnelTCPStack.parseIPv6("::1")
        XCTAssertEqual(bytes.count, 16)
        XCTAssertEqual(bytes.prefix(15).allSatisfy { $0 == 0 }, true)
        XCTAssertEqual(bytes[15], 1)
    }

    /// 实测拿到的设备地址必须能解析。
    func testParseRealDeviceAddress() throws {
        let local = try TunnelTCPStack.parseIPv6("fd37:f212:672d::2")
        let remote = try TunnelTCPStack.parseIPv6("fd37:f212:672d::1")
        XCTAssertEqual(local.count, 16)
        XCTAssertEqual(remote.count, 16)
        XCTAssertNotEqual(local, remote, "我方与设备地址必须不同")
        XCTAssertEqual(local.dropFirst(14), Data([0x00, 0x02]))
        XCTAssertEqual(remote.dropFirst(14), Data([0x00, 0x01]))
    }

    func testParseRejectsInvalid() {
        for text in ["", "not-an-address", "fd37:f212:672d:1:2:3:4:5:6", "gggg::1"] {
            XCTAssertThrowsError(try TunnelTCPStack.parseIPv6(text), "应当拒绝：\(text)")
        }
    }

    func testParseStripsBracketsAndZone() throws {
        XCTAssertEqual(
            try TunnelTCPStack.parseIPv6("[fd37:f212:672d::2]"),
            try TunnelTCPStack.parseIPv6("fd37:f212:672d::2")
        )
        XCTAssertEqual(
            try TunnelTCPStack.parseIPv6("fe80::1%en0"),
            try TunnelTCPStack.parseIPv6("fe80::1")
        )
    }

    func testFormatIPv6() throws {
        let bytes = try TunnelTCPStack.parseIPv6("fd37:f212:672d::2")
        let text = TunnelTCPStack.formatIPv6(bytes)
        XCTAssertEqual(text, "fd37:f212:672d:0:0:0:0:2")
    }

    // MARK: - TCP 校验和

    /// 一补码求和的性质：全零段的校验和是 0xFFFF 的反码。
    func testChecksumOfZeroSegment() {
        let source = Data(repeating: 0, count: 16)
        let destination = Data(repeating: 0, count: 16)
        let segment = Data(repeating: 0, count: 20)
        let checksum = TunnelTCPStack.tcpChecksum(source: source, destination: destination, segment: segment)
        // 伪首部的 nextHeader(6) 参与求和。
        XCTAssertEqual(checksum, ~UInt16(6))
    }

    /// 校验和必须随数据变化。
    func testChecksumDependsOnSegment() {
        let source = Data(repeating: 0x11, count: 16)
        let destination = Data(repeating: 0x22, count: 16)
        let a = TunnelTCPStack.tcpChecksum(source: source, destination: destination, segment: Data([1, 2, 3, 4]))
        let b = TunnelTCPStack.tcpChecksum(source: source, destination: destination, segment: Data([1, 2, 3, 5]))
        XCTAssertNotEqual(a, b)
    }

    func testChecksumDependsOnAddresses() {
        let segment = Data(repeating: 0x33, count: 20)
        let a = TunnelTCPStack.tcpChecksum(
            source: Data(repeating: 0x01, count: 16),
            destination: Data(repeating: 0x02, count: 16),
            segment: segment
        )
        let b = TunnelTCPStack.tcpChecksum(
            source: Data(repeating: 0x01, count: 16),
            destination: Data(repeating: 0x03, count: 16),
            segment: segment
        )
        XCTAssertNotEqual(a, b)
    }

    /// 奇数长度段的末尾补零必须参与求和。
    func testChecksumHandlesOddLength() {
        let source = Data(repeating: 0xAB, count: 16)
        let destination = Data(repeating: 0xCD, count: 16)
        let odd = TunnelTCPStack.tcpChecksum(source: source, destination: destination, segment: Data([1, 2, 3]))
        let even = TunnelTCPStack.tcpChecksum(source: source, destination: destination, segment: Data([1, 2, 3, 0]))
        XCTAssertEqual(odd, even, "末尾补零后应与等长偶数段一致")
    }

    // MARK: - 三次握手

    /// 握手必须发 SYN，并解析 SYN+ACK 后回 ACK。
    func testConnectPerformsThreeWayHandshake() async throws {
        let local = "fd37:f212:672d::2"
        let remote = "fd37:f212:672d::1"
        let script = HandshakeScript(
            localAddress: try TunnelTCPStack.parseIPv6(local),
            remoteAddress: try TunnelTCPStack.parseIPv6(remote),
            remotePort: 54_358,
            localPort: 49_152
        )
        let stack = try TunnelTCPStack(
            stream: script,
            configuration: .init(
                localAddress: local,
                remoteAddress: remote,
                remotePort: 54_358
            )
        )
        try await stack.connect()
        XCTAssertTrue(stack.isEstablished)
        XCTAssertGreaterThanOrEqual(script.sentPackets.count, 2, "应发出 SYN 与 ACK")
    }

    /// SYN+ACK 的 ack 必须等于我方 seq+1，否则不能建连。
    func testConnectRejectsBadAcknowledgement() async {
        let script = HandshakeScript(
            localAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::2"),
            remoteAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::1"),
            remotePort: 54_358,
            localPort: 49_152,
            wrongAck: true
        )
        let stack = try! TunnelTCPStack(
            stream: script,
            configuration: .init(
                localAddress: "fd37:f212:672d::2",
                remoteAddress: "fd37:f212:672d::1",
                remotePort: 54_358,
                timeout: 0.3
            )
        )
        do {
            try await stack.connect()
            XCTFail("错误的 ack 不应建连")
        } catch {
            XCTAssertFalse(stack.isEstablished)
        }
    }

    /// RST 必须被识别为连接被拒。
    func testConnectDetectsReset() async {
        let script = HandshakeScript(
            localAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::2"),
            remoteAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::1"),
            remotePort: 54_358,
            localPort: 49_152,
            sendReset: true
        )
        let stack = try! TunnelTCPStack(
            stream: script,
            configuration: .init(
                localAddress: "fd37:f212:672d::2",
                remoteAddress: "fd37:f212:672d::1",
                remotePort: 54_358,
                timeout: 0.5
            )
        )
        do {
            try await stack.connect()
            XCTFail("RST 应被拒绝")
        } catch let error as TunnelTCPStack.Failure {
            guard case .connectionRefused = error else {
                return XCTFail("应当是 connectionRefused，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 非 IPv6 的包必须被拒绝。
    func testRejectsNonIPv6Packet() async {
        let script = HandshakeScript(
            localAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::2"),
            remoteAddress: try! TunnelTCPStack.parseIPv6("fd37:f212:672d::1"),
            remotePort: 54_358,
            localPort: 49_152,
            ipv4Header: true
        )
        let stack = try! TunnelTCPStack(
            stream: script,
            configuration: .init(
                localAddress: "fd37:f212:672d::2",
                remoteAddress: "fd37:f212:672d::1",
                remotePort: 54_358,
                timeout: 0.3
            )
        )
        do {
            try await stack.connect()
            XCTFail("IPv4 包应被拒绝")
        } catch let error as TunnelTCPStack.Failure {
            guard case .notIPv6 = error else {
                return XCTFail("应当是 notIPv6，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 测试流

    /// 脚本化流：按需回应 SYN+ACK / RST / IPv4 包。
    final class HandshakeScript: ByteStream, @unchecked Sendable {
        private let lock = NSLock()
        private var toRead = Data()
        private(set) var sentPackets: [Data] = []

        private let remoteAddress: Data
        private let remotePort: UInt16
        private let localPort: UInt16
        private let wrongAck: Bool
        private let sendReset: Bool
        private let ipv4Header: Bool

        init(
            localAddress: Data,
            remoteAddress: Data,
            remotePort: UInt16,
            localPort: UInt16,
            wrongAck: Bool = false,
            sendReset: Bool = false,
            ipv4Header: Bool = false
        ) {
            self.remoteAddress = remoteAddress
            self.remotePort = remotePort
            self.localPort = localPort
            self.wrongAck = wrongAck
            self.sendReset = sendReset
            self.ipv4Header = ipv4Header
        }

        func read(max: Int) async throws -> Data? {
            lock.lock(); defer { lock.unlock() }
            guard !toRead.isEmpty else { return nil }
            let take = min(max, toRead.count)
            let out = toRead.prefix(take)
            toRead.removeFirst(take)
            return Data(out)
        }

        func write(_ data: Data) async throws {
            lock.lock()
            sentPackets.append(data)
            lock.unlock()

            // 收到 SYN 就排入回应。
            guard data.count >= 60 else { return }
            let tcpOffset = 40
            let flags = data[data.startIndex + tcpOffset + 13]
            guard flags & 0x02 != 0 else { return }

            if ipv4Header {
                lock.lock()
                var fake = Data([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0])
                fake.append(Data(repeating: 0, count: 28))
                toRead.append(fake)
                lock.unlock()
                return
            }

            let clientSeq = Self.u32(data, tcpOffset + 4)
            let responseFlags: UInt8 = sendReset ? 0x04 : (0x02 | 0x10)
            let serverSeq: UInt32 = 1000
            let ack = wrongAck ? clientSeq &+ 999 : clientSeq &+ 1

            var tcp = Data()
            tcp.append(UInt8(truncatingIfNeeded: remotePort >> 8))
            tcp.append(UInt8(truncatingIfNeeded: remotePort))
            tcp.append(UInt8(truncatingIfNeeded: localPort >> 8))
            tcp.append(UInt8(truncatingIfNeeded: localPort))
            tcp.append(contentsOf: Self.u32Bytes(serverSeq))
            tcp.append(contentsOf: Self.u32Bytes(ack))
            tcp.append(0x50)
            tcp.append(responseFlags)
            tcp.append(contentsOf: [0xFF, 0xFF])
            tcp.append(contentsOf: [0, 0, 0, 0])

            var packet = Data([0x60, 0, 0, 0])
            packet.append(UInt8(truncatingIfNeeded: tcp.count >> 8))
            packet.append(UInt8(truncatingIfNeeded: tcp.count))
            packet.append(6)
            packet.append(64)
            packet.append(remoteAddress)
            packet.append(Data(repeating: 0, count: 16))
            packet.append(tcp)

            lock.lock()
            toRead.append(packet)
            lock.unlock()
        }

        func close() async {}

        private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
            let base = data.startIndex + offset
            return UInt32(data[base]) << 24 | UInt32(data[base + 1]) << 16
                | UInt32(data[base + 2]) << 8 | UInt32(data[base + 3])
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
}
