import XCTest
@testable import TFRelay

/// CDTunnel 传输层握手的测试。
///
/// 真机实测：跳过这一步直接发 HTTP/2 前导，设备一个字节都不回
/// （抓包：发出 195 字节，收到 0 字节）。
/// `createTcpListener` 分配的端口是隧道传输层入口，TLS 之后必须先建网络接口。
final class CDTunnelHandshakeTests: XCTestCase {

    // MARK: - 常量

    func testMagicMatchesReference() {
        XCTAssertEqual(String(decoding: CDTunnelHandshake.magic, as: UTF8.self), "CDTunnel")
        XCTAssertEqual(CDTunnelHandshake.magic.count, 8)
    }

    /// 参考实现 `RemotePairingTcpTunnel.REQUESTED_MTU`。
    func testRequestedMTU() {
        XCTAssertEqual(CDTunnelHandshake.requestedMTU, 16_000)
    }

    // MARK: - 编码

    /// 线格式：`"CDTunnel"(8) || u16BE(len) || body`。
    func testPacketLayout() {
        let body = Data("{}".utf8)
        let packet = CDTunnelHandshake.encode(body)
        XCTAssertEqual(packet.count, 10 + body.count)
        XCTAssertEqual(String(decoding: packet.prefix(8), as: UTF8.self), "CDTunnel")
        XCTAssertEqual(packet[8], 0x00)
        XCTAssertEqual(packet[9], 0x02, "大端长度")
        XCTAssertEqual(Data(packet.suffix(2)), body)
    }

    func testLengthIsBigEndian() {
        let body = Data(repeating: 0x41, count: 300)
        let packet = CDTunnelHandshake.encode(body)
        XCTAssertEqual(Int(packet[8]) << 8 | Int(packet[9]), 300)
    }

    func testClientHandshakeRequestBody() throws {
        let packet = CDTunnelHandshake.clientHandshakeRequest(mtu: 16_000)
        let body = Data(packet.suffix(packet.count - 10))
        let json = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: body) as? [String: Any]
        )
        XCTAssertEqual(json["type"] as? String, "clientHandshakeRequest")
        XCTAssertEqual((json["mtu"] as? NSNumber)?.intValue, 16_000)
    }

    // MARK: - 解码

    func testDecodeBody() throws {
        let body = Data(#"{"type":"serverHandshakeResponse"}"#.utf8)
        let decoded = try CDTunnelHandshake.decodeBody(body)
        XCTAssertEqual(decoded["type"] as? String, "serverHandshakeResponse")
    }

    func testDecodeBodyRejectsInvalidJSON() {
        XCTAssertThrowsError(try CDTunnelHandshake.decodeBody(Data("not json".utf8)))
    }

    func testParseEstablished() throws {
        let response: [String: Any] = [
            "clientParameters": ["address": "fd00::1", "mtu": 1500],
            "serverParameters": ["address": "fd00::2"]
        ]
        let established = try CDTunnelHandshake.parseEstablished(response)
        XCTAssertEqual(established.address, "fd00::1")
        XCTAssertEqual(established.mtu, 1500)
    }

    func testParseEstablishedRejectsMissingParameters() {
        XCTAssertThrowsError(try CDTunnelHandshake.parseEstablished([:]))
        XCTAssertThrowsError(try CDTunnelHandshake.parseEstablished(["other": 1]))
        // address 为空也要拒绝：没有地址就无法建接口。
        XCTAssertThrowsError(
            try CDTunnelHandshake.parseEstablished(["clientParameters": ["address": ""]])
        )
    }

    func testParseEstablishedDefaultsMTU() throws {
        let response: [String: Any] = ["clientParameters": ["address": "fd00::1"]]
        let established = try CDTunnelHandshake.parseEstablished(response)
        XCTAssertEqual(established.mtu, CDTunnelHandshake.requestedMTU, "缺 mtu 时用请求值")
    }

    // MARK: - 握手

    /// 握手必须发出 clientHandshakeRequest 并解析响应。
    func testPerformSendsRequestAndParsesResponse() async throws {
        let response = #"{"clientParameters":{"address":"fd00::1","mtu":1500}}"#
        let body = Data(response.utf8)
        var packet = Data("CDTunnel".utf8)
        packet.append(UInt8(truncatingIfNeeded: body.count >> 8))
        packet.append(UInt8(truncatingIfNeeded: body.count))
        packet.append(body)

        let stream = ScriptedStream(reply: packet)
        let established = try await CDTunnelHandshake.perform(on: stream)

        XCTAssertEqual(established.address, "fd00::1")
        XCTAssertEqual(established.mtu, 1500)

        let sent = stream.written
        XCTAssertTrue(sent.starts(with: Data("CDTunnel".utf8)), "必须发 CDTunnel 魔数")
    }

    func testPerformRejectsBadMagic() async {
        let stream = ScriptedStream(reply: Data("WRONGMAGIC0000".utf8))
        do {
            _ = try await CDTunnelHandshake.perform(on: stream)
            XCTFail("魔数不符应当被拒绝")
        } catch let error as CDTunnelHandshake.Error {
            guard case .badMagic = error else {
                return XCTFail("应当是 badMagic，实际 \(error)")
            }
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    // MARK: - 测试流

    final class ScriptedStream: ByteStream, @unchecked Sendable {
        private let lock = NSLock()
        private var toRead: Data
        private(set) var written = Data()

        init(reply: Data) { self.toRead = reply }

        func read(max: Int) async throws -> Data? {
            lock.lock(); defer { lock.unlock() }
            guard !toRead.isEmpty else { return nil }
            let take = min(max, toRead.count)
            let out = toRead.prefix(take)
            toRead.removeFirst(take)
            return Data(out)
        }

        func write(_ data: Data) async throws {
            lock.lock(); written.append(data); lock.unlock()
        }

        func close() async {}
    }
}
