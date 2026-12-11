import Foundation
import Network

// MARK: - Bonjour 身份

/// Apple 广播的 6 字节反序 SipHash-2-4 身份标签。
/// 设备侧的 RSD 广播用它证明「这条广播属于我这份配对」，发现端用同样的 key 校验。
enum BonjourAuthTag {
    private static let mask: UInt64 = .max

    static func make(altIRK: Data, identifier: String) throws -> Data {
        guard altIRK.count == 16 else { throw BonjourError.invalidIRK }
        let identifierBytes = Data(identifier.utf8)
        guard identifierBytes.count <= 255 else { throw BonjourError.invalidIdentity }

        func le64(_ bytes: Data.SubSequence) -> UInt64 {
            var value: UInt64 = 0
            for index in stride(from: bytes.count - 1, through: 0, by: -1) {
                value = value &* 256 &+ UInt64(bytes[bytes.startIndex + index])
            }
            return value
        }

        func rotate(_ value: UInt64, _ shift: UInt64) -> UInt64 {
            ((value << shift) | (value >> (64 - shift))) & mask
        }

        let k0 = le64(altIRK.prefix(8))
        let k1 = le64(altIRK.suffix(8).prefix(8))

        var v0: UInt64 = 0x736f_6d65_7073_6575 ^ k0
        var v1: UInt64 = 0x646f_7261_6e64_6f6d ^ k1
        var v2: UInt64 = 0x6c79_6765_6e65_7261 ^ k0
        var v3: UInt64 = 0x7465_6462_7974_6573 ^ k1

        func round() {
            v0 = (v0 &+ v1) & mask
            v1 = rotate(v1, 13) ^ v0
            v0 = rotate(v0, 32)
            v2 = (v2 &+ v3) & mask
            v3 = rotate(v3, 16) ^ v2
            v0 = (v0 &+ v3) & mask
            v3 = rotate(v3, 21) ^ v0
            v2 = (v2 &+ v1) & mask
            v1 = rotate(v1, 17) ^ v2
            v2 = rotate(v2, 32)
        }

        var offset = 0
        let bytes = [UInt8](identifierBytes)
        while offset + 8 <= bytes.count {
            var m: UInt64 = 0
            for index in 0 ..< 8 { m |= UInt64(bytes[offset + index]) << (8 * UInt64(index)) }
            v3 ^= m
            round()
            round()
            v0 ^= m
            offset += 8
        }

        var tail: UInt64 = 0
        for index in 0 ..< (bytes.count - offset) {
            tail |= UInt64(bytes[offset + index]) << (8 * UInt64(index))
        }
        let last = (UInt64(bytes.count) << 56) | tail

        v3 ^= last
        round()
        round()
        v0 ^= last
        v2 ^= 255
        round()
        round()
        round()
        round()

        let result = v0 ^ v1 ^ v2 ^ v3
        var out = Data()
        for index in [5, 4, 3, 2, 1, 0] {
            out.append(UInt8((result >> (8 * UInt64(index))) & 0xff))
        }
        return out
    }
}

// MARK: - TXT

enum BonjourTXT {
    /// 配对广播使用的 TXT。名字与型号沿用源项目的基线，便于设备侧识别。
    static func pairing(identifier: String, hostAltIRK: Data) throws -> [(String, String)] {
        let tag = try BonjourAuthTag.make(altIRK: hostAltIRK, identifier: identifier)
        return [
            ("name", "Scripting WLOC"),
            ("identifier", identifier),
            ("authTag", tag.base64EncodedString()),
            ("model", "Mac17,7"),
            ("flags", "1"),
            ("ver", "26"),
            ("minVer", "17")
        ]
    }

    /// RFC 6763：长度前缀的 key=value 序列。
    static func encode(_ pairs: [(String, String)]) -> Data {
        var out = Data()
        for (key, value) in pairs {
            let entry = Data("\(key)=\(value)".utf8)
            guard entry.count <= 255 else { continue }
            out.append(UInt8(entry.count))
            out.append(entry)
        }
        return out
    }

    static func decode(_ data: Data) -> [String: String] {
        var result: [String: String] = [:]
        var offset = 0
        while offset < data.count {
            let length = Int(data[data.startIndex + offset])
            offset += 1
            guard offset + length <= data.count else { break }
            let base = data.startIndex
            let entry = data.subdata(in: base + offset ..< base + offset + length)
            offset += length
            if let text = String(data: entry, encoding: .utf8), let separator = text.firstIndex(of: "=") {
                result[String(text[text.startIndex ..< separator])] = String(text[text.index(after: separator)...])
            } else {
                result[String(decoding: entry, as: UTF8.self)] = ""
            }
        }
        return result
    }
}

// MARK: - 发现

struct PairingAdvertisement: Sendable {
    var port: UInt16
    /// 数值化的 IPv4/IPv6，已去掉带 scope 的链路本地地址。
    var addresses: [String]
}

/// 只返回 TXT 身份能通过当前记录 IRK 校验的端点。
/// 用 NWBrowser 而不是 NetServiceBrowser：后者依赖 runloop，在异步上下文里会阻塞线程。
final class PairingServiceBrowser: @unchecked Sendable {
    private let queue = DispatchQueue(label: "tf-relay.bonjour")

    func discover(altIRK: Data, timeout: TimeInterval = 5) async -> PairingAdvertisement? {
        guard altIRK.count == 16 else { return nil }

        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjour(type: "_remotepairing._tcp", domain: nil),
            using: parameters
        )

        let lock = NSLock()
        var finished = false
        var seen = Set<String>()

        return await withCheckedContinuation { (continuation: CheckedContinuation<PairingAdvertisement?, Never>) in
            func finish(_ value: PairingAdvertisement?) {
                lock.lock()
                if finished {
                    lock.unlock()
                    return
                }
                finished = true
                lock.unlock()
                browser.cancel()
                continuation.resume(returning: value)
            }

            browser.browseResultsChangedHandler = { results, _ in
                lock.lock()
                let active = !finished
                lock.unlock()
                guard active else { return }

                for result in results {
                    guard case .service(let name, _, _, _) = result.endpoint else { continue }
                    lock.lock()
                    let isNew = !seen.contains(name) && seen.count < 16
                    if isNew { seen.insert(name) }
                    lock.unlock()
                    guard isNew else { continue }

                    guard case .bonjour(let txtRecord) = result.metadata else { continue }
                    let txt = txtRecord.dictionary
                    let identifier = txt["identifier"] ?? name
                    guard let tagText = txt["authTag"],
                          let tag = Data(base64Encoded: tagText),
                          let expected = try? BonjourAuthTag.make(altIRK: altIRK, identifier: identifier),
                          Bytes.equalConstantTime(tag, expected) else { continue }

                    Self.resolve(result.endpoint, queue: self.queue) { advertisement in
                        guard let advertisement else { return }
                        finish(advertisement)
                    }
                }
            }

            browser.stateUpdateHandler = { state in
                if case .failed = state { finish(nil) }
                if case .cancelled = state { finish(nil) }
            }

            browser.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
    }

    /// 由端点建立一次连接，只为了拿到远端地址与端口，随后立即取消。
    private static func resolve(
        _ endpoint: NWEndpoint,
        queue: DispatchQueue,
        completion: @escaping @Sendable (PairingAdvertisement?) -> Void
    ) {
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let connection = NWConnection(to: endpoint, using: parameters)
        let lock = NSLock()
        var settled = false

        func finish(_ value: PairingAdvertisement?) {
            lock.lock()
            if settled {
                lock.unlock()
                return
            }
            settled = true
            lock.unlock()
            connection.cancel()
            completion(value)
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard let remote = connection.currentPath?.remoteEndpoint,
                      case .hostPort(let host, let port) = remote else {
                    finish(nil)
                    return
                }
                let address: String
                switch host {
                case .ipv4(let value): address = "\(value)"
                case .ipv6(let value): address = "\(value)"
                case .name(let value, _): address = value
                @unknown default: address = ""
                }
                let numeric = address.replacingOccurrences(of: "[", with: "").replacingOccurrences(of: "]", with: "")
                guard !numeric.isEmpty, !numeric.contains("%") else {
                    finish(nil)
                    return
                }
                let rawPort = port.rawValue
                guard rawPort > 0, rawPort <= 65535 else {
                    finish(nil)
                    return
                }
                finish(PairingAdvertisement(port: rawPort, addresses: [numeric]))
            case .failed:
                finish(nil)
            case .waiting:
                finish(nil)
            default:
                break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 3) { finish(nil) }
    }
}

enum BonjourError: LocalizedError {
    case invalidIRK
    case invalidIdentity

    var errorDescription: String? {
        switch self {
        case .invalidIRK: return "Bonjour 身份 IRK 长度无效"
        case .invalidIdentity: return "Bonjour 身份标识过长"
        }
    }
}