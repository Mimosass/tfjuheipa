import Foundation

/// CoreDevice 隧道的传输层握手。
///
/// ## 为什么需要
///
/// 真机实测：TLS 1.2 握手成功、`createTcpListener` 拿到端口，但连上去发
/// HTTP/2 前导 + RemoteXPC 帧后，设备**一个字节都不回**（抓包确认发出 195 字节、
/// 收到 0 字节）。
///
/// 根因：`createTcpListener` 分配的端口是**隧道传输层**的入口，不是 RSD 服务入口。
/// TLS 握手之后必须先发 CDTunnel 握手包建立网络接口，然后才能在隧道**之上**跑
/// RemoteXPC。
///
/// 参考实现 `pymobiledevice3/remote/tunnel_service.py`：
/// ```python
/// handshake_response = await tunnel.request_tunnel_establish()
/// await tunnel.start_tunnel(
///     handshake_response["clientParameters"]["address"],
///     handshake_response["clientParameters"]["mtu"], ...)
/// ```
///
/// ## 线格式（参考实现 `CDTunnelPacket`）
///
/// ```
/// "CDTunnel"(8 字节) || u16BE(body 长度) || body
/// ```
///
/// body 是 JSON：`{"type":"clientHandshakeRequest","mtu":16000}`。
/// 响应同样是 CDTunnel 包，JSON 里 `clientParameters` 带 `address` 与 `mtu`。
enum CDTunnelHandshake {

    /// 参考实现的 `CDTUNNEL_MAGIC`。
    static let magic = Data("CDTunnel".utf8)
    /// TCP 隧道的请求 MTU（参考实现 `RemotePairingTcpTunnel.REQUESTED_MTU`）。
    static let requestedMTU = 16_000

    enum Error: LocalizedError {
        case streamClosed(String)
        case badMagic(String)
        case truncated(String)
        case malformedJSON(String)
        case missingClientParameters

        var errorDescription: String? {
            switch self {
            case .streamClosed(let phase):
                return "CDTunnel 握手在\(phase)期间被对端关闭"
            case .badMagic(let found):
                return "CDTunnel 魔数不符：\(found)"
            case .truncated(let detail):
                return "CDTunnel 报文被截断：\(detail)"
            case .malformedJSON(let detail):
                return "CDTunnel 响应不是合法 JSON：\(detail)"
            case .missingClientParameters:
                return "CDTunnel 响应里没有 clientParameters"
            }
        }
    }

    /// 握手结果：设备分配给隧道的地址与 MTU。
    struct Established {
        /// 隧道对端地址（如 `fd00::1`）。
        var address: String
        /// 设备确认的 MTU。
        var mtu: Int
        /// 完整响应，供诊断。
        var raw: [String: Any]
    }

    // MARK: - 编码

    /// 编码一个 CDTunnel 包。
    static func encode(_ body: Data) -> Data {
        var out = Data()
        out.append(magic)
        out.append(UInt8(truncatingIfNeeded: body.count >> 8))
        out.append(UInt8(truncatingIfNeeded: body.count))
        out.append(body)
        return out
    }

    /// 编码 `clientHandshakeRequest`。
    static func clientHandshakeRequest(mtu: Int = requestedMTU) -> Data {
        let json = #"{"type":"clientHandshakeRequest","mtu":\#(mtu)}"#
        return encode(Data(json.utf8))
    }

    // MARK: - 解码

    /// 解码一个 CDTunnel 包的 body（调用方已剥掉 10 字节头）。
    static func decodeBody(_ body: Data) throws -> [String: Any] {
        guard let object = try? JSONSerialization.jsonObject(with: body, options: []),
              let dict = object as? [String: Any] else {
            throw Error.malformedJSON(String(decoding: body.prefix(120), as: UTF8.self))
        }
        return dict
    }

    /// 从响应里取 `clientParameters`。
    static func parseEstablished(_ response: [String: Any]) throws -> Established {
        guard let parameters = response["clientParameters"] as? [String: Any] else {
            throw Error.missingClientParameters
        }
        let address = parameters["address"] as? String ?? ""
        let mtu = (parameters["mtu"] as? NSNumber)?.intValue
            ?? (parameters["mtu"] as? Int)
            ?? requestedMTU
        guard !address.isEmpty else {
            throw Error.missingClientParameters
        }
        return Established(address: address, mtu: mtu, raw: response)
    }

    // MARK: - 握手

    /// 发送 `clientHandshakeRequest` 并读取响应。
    static func perform(on stream: ByteStream) async throws -> Established {
        let reader = BufferedReader(stream)

        try await writeAll(stream, clientHandshakeRequest())

        // 响应头：magic(8) + u16BE(length)。
        let header = try await reader.readExact(10)
        let headerBytes = [UInt8](header)
        let receivedMagic = Data(headerBytes[0 ..< 8])
        guard receivedMagic == magic else {
            throw Error.badMagic(String(decoding: receivedMagic, as: UTF8.self))
        }
        let length = Int(headerBytes[8]) << 8 | Int(headerBytes[9])
        guard length > 0, length <= 65_535 else {
            throw Error.truncated("声明长度 \(length)")
        }
        let body = try await reader.readExact(length)
        let response = try decodeBody(body)
        return try parseEstablished(response)
    }

    /// 读一个完整的 CDTunnel 包（诊断用）。
    static func readPacket(from reader: BufferedReader) async throws -> [String: Any] {
        let header = try await reader.readExact(10)
        let headerBytes = [UInt8](header)
        let receivedMagic = Data(headerBytes[0 ..< 8])
        guard receivedMagic == magic else {
            throw Error.badMagic(String(decoding: receivedMagic, as: UTF8.self))
        }
        let length = Int(headerBytes[8]) << 8 | Int(headerBytes[9])
        let body = try await reader.readExact(length)
        return try decodeBody(body)
    }
}
