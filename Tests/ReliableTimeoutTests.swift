import XCTest
@testable import TFRelay

/// 可靠超时的测试。
///
/// 真机实测：TLS 1.2 握手成功后卡在「读取设备服务」不动。
/// 根因是 `discoveryRequest` 的 deadline 只在每轮循环开头检查，
/// 而 `reader.readExact(9)` 是阻塞的——设备不回应就永久挂住。
///
/// 这里的测试验证：超时**真的**在期限附近返回，而不是等 body 跑完。
final class ReliableTimeoutTests: XCTestCase {

    /// 必然挂起的 body 必须在期限附近返回。
    func testHangingBodyTimesOut() async {
        let started = Date()
        do {
            _ = try await ReliableTimeout.run(seconds: 0.5) {
                // 永不返回：模拟阻塞在 ByteStream.read 的 continuation 上。
                try await Task.sleep(nanoseconds: 60_000_000_000)
                return 42
            }
            XCTFail("挂起的 body 应当超时")
        } catch let error as ReliableTimeout.TimeoutError {
            guard case .expired = error else {
                return XCTFail("应当是 expired，实际 \(error)")
            }
            let elapsed = Date().timeIntervalSince(started)
            XCTAssertLessThan(elapsed, 3, "必须在期限附近返回，实际等了 \(elapsed) 秒")
        } catch {
            XCTFail("意外错误：\(error)")
        }
    }

    /// 正常完成时返回结果，不触发超时。
    func testFastBodyReturnsResult() async throws {
        let value = try await ReliableTimeout.run(seconds: 5) {
            try await Task.sleep(nanoseconds: 10_000_000)
            return "ok"
        }
        XCTAssertEqual(value, "ok")
    }

    /// body 抛错时原样传出。
    func testBodyErrorPropagates() async {
        struct Boom: Error {}
        do {
            _ = try await ReliableTimeout.run(seconds: 5) { throw Boom() }
            XCTFail("应当抛出 body 的错误")
        } catch is Boom {
            // 预期
        } catch {
            XCTFail("应当是 Boom，实际 \(error)")
        }
    }

    /// 超时分支必须调用 onTimeout，用于显式终止底层连接。
    func testOnTimeoutIsCalled() async {
        let flag = CallFlag()
        do {
            _ = try await ReliableTimeout.run(
                seconds: 0.3,
                onTimeout: { flag.mark() }
            ) {
                try await Task.sleep(nanoseconds: 60_000_000_000)
                return 1
            }
            XCTFail("应当超时")
        } catch {
            XCTAssertTrue(flag.wasCalled, "超时分支必须调用 onTimeout 终止底层资源")
        }
    }

    /// 非法期限必须立刻拒绝，不能挂住。
    func testInvalidSecondsRejected() async {
        for seconds in [0.0, -1.0, Double.nan, Double.infinity] {
            do {
                _ = try await ReliableTimeout.run(seconds: seconds) { 1 }
                XCTFail("非法期限 \(seconds) 应当被拒绝")
            } catch let error as ReliableTimeout.TimeoutError {
                guard case .invalidSeconds = error else {
                    return XCTFail("应当是 invalidSeconds，实际 \(error)")
                }
            } catch {
                XCTFail("意外错误：\(error)")
            }
        }
    }

    /// 期限很大时不能溢出成 0（否则会立刻超时）。
    func testHugeSecondsDoesNotOverflow() async throws {
        let value = try await ReliableTimeout.run(seconds: 1e18) { "ok" }
        XCTAssertEqual(value, "ok", "超大期限不应溢出成立即超时")
    }

    /// 结果只取一次：body 与 deadline 同时完成时不会 double-resume。
    func testNoDoubleResume() async throws {
        let value = try await ReliableTimeout.run(seconds: 0.2) {
            try await Task.sleep(nanoseconds: 100_000_000)
            return 7
        }
        XCTAssertEqual(value, 7)
    }

    final class CallFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var called = false
        var wasCalled: Bool {
            lock.lock(); defer { lock.unlock() }
            return called
        }
        func mark() {
            lock.lock(); called = true; lock.unlock()
        }
    }
}

// MARK: - 自检期限回归

/// 自检的整段期限必须真的生效。
///
/// 真机实测：加了 8 个握手变体后，自检跑了两分钟还没结束。
/// 三处期限缺失：
///   1. `listServices` 的 `timeout` 参数根本没被使用
///   2. 每个变体的 `TunnelTCPStack.connect()` 无期限
///   3. `perform` 的 `timeout` 只写在签名里，函数体从未使用
///      —— `readPeerInfo` 的 512 次帧循环可以无限挂住
final class DiagnosticDeadlineTests: XCTestCase {

    private func source(_ relativePath: String) throws -> String {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(relativePath)
        return try String(contentsOf: url, encoding: .utf8)
    }

    /// `listServices` 必须把 `timeout` 用上。
    func testListServicesUsesTimeoutParameter() throws {
        let code = try source("Sources/RSD/Device/RSDTunnelClient.swift")
        guard let range = code.range(of: "func listServices(") else {
            return XCTFail("未找到 listServices")
        }
        let body = String(code[range.upperBound...].prefix(3200))
        XCTAssertTrue(
            body.contains("ReliableTimeout.run"),
            "listServices 必须用 ReliableTimeout 包住变体循环，否则 8 个变体可跑上百秒"
        )
        XCTAssertTrue(
            body.contains("seconds: timeout"),
            "必须用传入的 timeout 作为总期限"
        )
    }

    /// 每个变体的 TCP 建连必须有期限。
    func testVariantConnectHasDeadline() throws {
        let code = try source("Sources/RSD/Device/RSDTunnelClient.swift")
        guard let range = code.range(of: "makeStream: {") else {
            return XCTFail("未找到 makeStream 闭包")
        }
        let body = String(code[range.upperBound...].prefix(1200))
        XCTAssertTrue(
            body.contains("try await stack.connect()") && body.contains("ReliableTimeout.run"),
            "makeStream 里的 stack.connect() 必须有期限——connect 内部轮询会挂住"
        )
    }

    /// `perform` 的调用点必须套期限（因为它内部的 timeout 参数是死参数）。
    func testPerformIsWrappedWithDeadline() throws {
        let code = try source("Sources/RSD/Core/RemoteXPCHandshake.swift")
        guard let range = code.range(of: "static func performTryingVariants") else {
            return XCTFail("未找到 performTryingVariants")
        }
        let body = String(code[range.upperBound...].prefix(2200))
        XCTAssertTrue(
            body.contains("ReliableTimeout.run"),
            """
            perform 的 timeout 参数只在签名里、函数体从未使用；
            readPeerInfo 的 512 次帧循环可以无限挂住，必须在调用点套期限。
            """
        )
    }

    /// 变体总时长不得超过调用方给的期限。
    func testTotalTimeIsBounded() async {
        // 模拟 8 个变体全部挂起：整体仍必须在期限附近返回。
        let started = Date()
        do {
            _ = try await ReliableTimeout.run(seconds: 1) {
                var attempts = 0
                for _ in 0 ..< 8 {
                    attempts += 1
                    try? await Task.sleep(nanoseconds: 10_000_000_000)
                }
                return attempts
            }
            XCTFail("应当超时")
        } catch {
            let elapsed = Date().timeIntervalSince(started)
            XCTAssertLessThan(elapsed, 3, "8 个变体全挂起时也必须在期限附近返回，实际 \(elapsed) 秒")
        }
    }
}
