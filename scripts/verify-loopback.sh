#!/bin/bash
# 登录回环服务的本机自检。
#
# 为什么需要它：单元测试跑在 iOS 模拟器里，无法调试套接字行为；而手写一个
# "等价简化版"验证会误判——上轮就因此把问题归给了实现。这里**直接编译
# 仓库里的真实源文件**，在 macOS 上跑真实 Network 栈。
#
# 验证范围：
#   ✓ 请求解析、路径解析、MIME、缓存头、404、非 GET、目录穿越
#   ✓ 大响应（3 MB）是否被截断
#   ✗ iOS 上 WKWebView 是否把 127.0.0.1 当安全上下文 —— 只能真机
#   ✗ iOS 模拟器的 Network 栈差异 —— 只能真机
#
# 用法：./scripts/verify-loopback.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp "$ROOT/Sources/StoreLogin/LoginLoopbackServer.swift" "$WORK/"

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation
import Network

// 从 WebLoginRuntime.swift 摘出的错误类型，真实实现依赖它。
enum LoginRuntimeError: LocalizedError {
    case resourceMissing(String), loadFailed(String), scriptFailed(String)
    case serverStartFailed(String), closed, cancelled
    var errorDescription: String? { nil }
}

let root = FileManager.default.temporaryDirectory
    .appendingPathComponent("loopback-verify-\(UUID().uuidString)")
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: root) }

try Data("export const initialize = () => {};".utf8)
    .write(to: root.appendingPathComponent("bridge.mjs"))
try Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00])
    .write(to: root.appendingPathComponent("sap.wasm"))
// 3 MB：用来确认 send 后立刻 cancel 不会截断响应。
let big = Data(repeating: 0x41, count: 3_000_000)
try big.write(to: root.appendingPathComponent("big.bin"))
// 资源目录之外的文件：目录穿越必须读不到它。
let secret = root.deletingLastPathComponent()
    .appendingPathComponent("loopback-secret-\(UUID().uuidString).txt")
try Data("SECRET".utf8).write(to: secret)
defer { try? FileManager.default.removeItem(at: secret) }

let server = LoginLoopbackServer(root: root)
let base = try server.start()
defer { server.stop() }
let port = UInt16(base.port ?? 0)
guard port > 0 else { print("FAIL: 未分配端口"); exit(1) }

var failures = 0

func check(_ name: String, _ condition: Bool, _ detail: String = "") {
    if condition {
        print("  PASS  \(name)\(detail.isEmpty ? "" : "（\(detail)）")")
    } else {
        print("  FAIL  \(name)\(detail.isEmpty ? "" : "（\(detail)）")")
        failures += 1
    }
}

/// 发一次请求，返回状态码、响应头与正文。
func request(method: String = "GET", path: String) -> (status: Int, headers: [String: String], body: Data) {
    let connection = NWConnection(
        host: .ipv4(.loopback),
        port: NWEndpoint.Port(rawValue: port)!,
        using: .tcp
    )
    let queue = DispatchQueue(label: "verify.client")
    let ready = DispatchSemaphore(value: 0)
    connection.stateUpdateHandler = { state in
        switch state {
        case .ready, .failed, .waiting, .cancelled: ready.signal()
        default: break
        }
    }
    connection.start(queue: queue)
    defer { connection.cancel() }
    _ = ready.wait(timeout: .now() + 10)

    let sent = DispatchSemaphore(value: 0)
    connection.send(
        content: Data("\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".utf8),
        completion: .contentProcessed { _ in sent.signal() }
    )
    _ = sent.wait(timeout: .now() + 10)

    var buffer = Data()
    let done = DispatchSemaphore(value: 0)
    func pump() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
            if let data, !data.isEmpty { buffer.append(data) }
            if isComplete || error != nil { done.signal() } else { pump() }
        }
    }
    pump()
    _ = done.wait(timeout: .now() + 30)

    guard let terminator = buffer.range(of: Data("\r\n\r\n".utf8)) else {
        return (-1, [:], Data())
    }
    let head = String(decoding: buffer.subdata(in: 0 ..< terminator.lowerBound), as: UTF8.self)
    let body = buffer.subdata(in: terminator.upperBound ..< buffer.count)
    var lines = head.components(separatedBy: "\r\n")
    let status = Int(lines.removeFirst().split(separator: " ").dropFirst().first.map(String.init) ?? "") ?? 0
    var headers: [String: String] = [:]
    for line in lines {
        guard let colon = line.firstIndex(of: ":") else { continue }
        headers[String(line[line.startIndex ..< colon]).lowercased()] =
            String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
    }
    return (status, headers, body)
}

print("登录回环服务自检（macOS 真实 Network 栈，端口 \(port)）")
print("")

let module = request(path: "/bridge.mjs")
check("模块脚本返回 200", module.status == 200, "status=\(module.status)")
check("mjs 以 text/javascript 提供",
      module.headers["content-type"] == "text/javascript",
      module.headers["content-type"] ?? "无")
check("响应禁用缓存",
      module.headers["cache-control"] == "no-store",
      module.headers["cache-control"] ?? "无")

let wasm = request(path: "/sap.wasm")
check("WASM 以 application/wasm 提供",
      wasm.headers["content-type"] == "application/wasm",
      wasm.headers["content-type"] ?? "无")
check("WASM 魔数原样返回",
      Array(wasm.body.prefix(4)) == [0x00, 0x61, 0x73, 0x6D])

let index = request(path: "/")
check("根路径返回引导页", index.status == 200, "status=\(index.status)")
check("引导页是 HTML",
      index.headers["content-type"] == "text/html",
      index.headers["content-type"] ?? "无")
check("引导页含 module 脚本上下文",
      String(decoding: index.body, as: UTF8.self).contains("type=\"module\""))

let missing = request(path: "/absent.mjs")
check("缺失文件返回 404", missing.status == 404, "status=\(missing.status)")

for method in ["POST", "HEAD", "PUT", "DELETE"] {
    let rejected = request(method: method, path: "/bridge.mjs")
    check("\(method) 被拒绝", rejected.status == 405, "status=\(rejected.status)")
}

for path in ["/../\(secret.lastPathComponent)", "/%2e%2e/\(secret.lastPathComponent)"] {
    let traversal = request(path: path)
    check("目录穿越被拒：\(path)",
          traversal.status != 200 && !String(decoding: traversal.body, as: UTF8.self).contains("SECRET"),
          "status=\(traversal.status)")
}

let large = request(path: "/big.bin")
check("3 MB 响应未被截断",
      large.body.count == big.count,
      "收到 \(large.body.count) / 期望 \(big.count)")

print("")
if failures == 0 {
    print("全部通过。注意：本自检不能替代真机验证——")
    print("  · WKWebView 是否把 127.0.0.1 当安全上下文")
    print("  · iOS 上 Network 栈的实际收发行为")
    exit(0)
}
print("\(failures) 项失败")
exit(1)
SWIFT

echo "编译真实源文件…"
swiftc -O -o "$WORK/verify" "$WORK/LoginLoopbackServer.swift" "$WORK/main.swift" 2>&1 | grep -E "error:" && {
    echo "编译失败" >&2
    exit 1
}

"$WORK/verify"
