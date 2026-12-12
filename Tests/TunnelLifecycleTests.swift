import XCTest
@testable import TFRelay

/// 隧道建立顺序的测试。
///
/// 真机实测：配对验证通过、拿到隧道端口，但 TLS-PSK 握手被设备
/// protocol_version(70) 拒绝。根因是拿到端口后**提前关闭了 pairing 连接**——
/// createTcpListener 分配的监听随连接关闭而失效，连上去的已是另一个服务。
///
/// 源项目 src/rsd/device.ts 的顺序是：
///   verified() → createTcpListener() → openTunnel() → use(tunnel)
///   finally { quiet(tunnel); quiet(client) }
/// pairing 连接一直存活到隧道用完。
final class TunnelLifecycleTests: XCTestCase {

    /// 源码必须保持 pairing 连接存活到隧道结束。
    func testPairingConnectionStaysAliveDuringTunnel() throws {
        let source = try tunnelSource()
        // 找到 createTcpListener 之后的实现：不得出现「先 close 再建隧道」。
        guard let listenerRange = source.range(of: "createTcpListener()") else {
            return XCTFail("未找到 createTcpListener 调用")
        }
        let afterListener = String(source[listenerRange.upperBound...])

        // createTcpListener 之后到 RSDTunnelClient 构造之前，不应有 close。
        guard let tunnelRange = afterListener.range(of: "RSDTunnelClient(") else {
            return XCTFail("未找到 RSDTunnelClient 构造")
        }
        let between = String(afterListener[..<tunnelRange.lowerBound])
        XCTAssertFalse(
            between.contains("pairing.client.close()"),
            """
            createTcpListener 之后、RSDTunnelClient 之前不得关闭 pairing 连接：
            监听随连接关闭而失效，设备会回 protocol_version(70)。
            实际代码段：\(between)
            """
        )
    }

    /// 隧道结束后必须关闭 pairing 连接，不能泄漏。
    func testPairingConnectionIsClosedAfterTunnel() throws {
        let source = try tunnelSource()
        guard let tunnelRange = source.range(of: "RSDTunnelClient(") else {
            return XCTFail("未找到 RSDTunnelClient 构造")
        }
        let afterTunnel = String(source[tunnelRange.upperBound...])
        XCTAssertTrue(
            afterTunnel.contains("pairing.client.close()"),
            "隧道用完后必须关闭 pairing 连接，否则连接泄漏"
        )
    }

    /// 自检路径同样不能提前关闭。
    func testDiagnosticsKeepsPairingAlive() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/Diagnostics.swift")
        let source = try String(contentsOf: url, encoding: .utf8)

        guard let listenerRange = source.range(of: "createTcpListener()") else {
            return XCTFail("自检里未找到 createTcpListener")
        }
        let afterListener = String(source[listenerRange.upperBound...])
        guard let tunnelRange = afterListener.range(of: "RSDTunnelClient(") else {
            return XCTFail("自检里未找到 RSDTunnelClient")
        }
        let between = String(afterListener[..<tunnelRange.lowerBound])
        XCTAssertFalse(
            between.contains("pairing.client.close()"),
            "自检同样不得在隧道建立前关闭 pairing 连接"
        )
    }

    private func tunnelSource() throws -> String {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/RSD/RSDCoordinator.swift")
        return try String(contentsOf: url, encoding: .utf8)
    }
}
