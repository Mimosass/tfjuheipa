import Foundation
import Network

// MARK: - 配对会话

// 反向 TCP 监听配合 Bonjour：设备作为发起端，本机作为设备侧响应端。
// UI 持有自己的 host；取消会及时返回，底层任务独占另一份副本直到结束。

extension PairSetup {
    /// pair-setup M1–M6，返回配对记录。
    /// 每次调用独占 socket；调用方负责等待底层任务结束后再清空密钥。
    static func acceptPairing(
        socket: RPPairingSocket,
        host: PairingHostIdentity,
        pin: String,
        pinless: Bool,
        check: @escaping () throws -> Void,
        status: @escaping (String) -> Void
    ) async throws -> PairingRecord {
        func send(_ entries: [TLV8Entry]) async throws {
            try check()
            let encoded = TLV8.encode(entries)
            try await socket.sendPlain([
                "event": ["_0": ["pairingData": ["_0": [
                    "data": encoded.base64EncodedString(),
                    "startNewSession": false,
                    "kind": "setupManualPairing"
                ]]]]
            ])
            try check()
        }

        func receive(_ state: UInt8) async throws -> [UInt8: Data] {
            try check()
            let value = try await socket.receive()
            try check()
            return try pairingMessage(value, state: state)
        }

        // 握手
        try check()
        let request = try await socket.receive()
        try check()
        try await socket.sendPlain(handshakeResponse(request, pinless: pinless))
        try check()

        // M1
        _ = try await receive(1)

        // M2：发 SRP 挑战
        let challenge = try SRP.create(pin: pin)
        try check()
        try await send([
            TLV8Entry(type: TLV8Type.state, data: Data([2])),
            TLV8Entry(type: TLV8Type.salt, data: challenge.salt),
            TLV8Entry(type: TLV8Type.publicKey, data: challenge.publicKey)
        ])

        // M3：设备提交 A 与 proof
        let m3 = try await receive(3)
        guard let clientPublicKey = m3[TLV8Type.publicKey], !clientPublicKey.isEmpty, clientPublicKey.count <= 384,
              let clientProof = m3[TLV8Type.proof], clientProof.count == 64 else {
            throw PairSetupError.srpProofMismatch
        }
        let proved = try challenge.prove(clientPublic: clientPublicKey)
        try check()

        guard Bytes.equalConstantTime(clientProof, proved.clientProof) else {
            try? await send([
                TLV8Entry(type: TLV8Type.state, data: Data([4])),
                TLV8Entry(type: TLV8Type.errorResponse, data: Data([2]))
            ])
            throw PairSetupError.srpProofMismatch
        }

        // M4：确认 proof
        try await send([
            TLV8Entry(type: TLV8Type.state, data: Data([4])),
            TLV8Entry(type: TLV8Type.proof, data: proved.serverProof)
        ])

        let cipher = RSDCrypto.hkdfSha512(
            ikm: proved.key,
            salt: Data("Pair-Setup-Encrypt-Salt".utf8),
            info: Data("Pair-Setup-Encrypt-Info".utf8)
        )
        try check()

        // M5：设备身份
        let m5 = try await receive(5)
        guard let encrypted = m5[TLV8Type.encryptedData], encrypted.count >= 16 else {
            throw PairSetupError.missingDeviceIdentity
        }
        let plain = try RSDCrypto.chachaOpen(key: cipher, nonce: pairingNonce(5), ciphertext: encrypted)
        try check()

        let identityEntries = try TLV8.strictDecode(plain)
        var identity: [UInt8: Data] = [:]
        for entry in identityEntries { identity[entry.type] = entry.data }

        guard let infoBytes = identity[TLV8Type.info] else { throw PairSetupError.missingDeviceIdentity }
        let infoValue = try OPACK.decode(infoBytes)
        guard case .dictionary(let info) = infoValue else { throw PairSetupError.missingDeviceIdentity }

        func infoField(_ name: String) -> OpackValue? {
            info.first { $0.0 == name }?.1
        }

        guard case .data(let altIRK)? = infoField("altIRK"), altIRK.count == 16 else {
            throw PairSetupError.invalidIRK
        }
        var deviceName = ""
        var deviceUDID = ""
        for field in ["accountID", "model", "name", "remotepairing_udid"] {
            guard case .string(let text)? = infoField(field), text.utf8.count <= 1024, !text.contains("\0") else {
                throw PairSetupError.invalidDeviceField(field)
            }
            if field == "name" { deviceName = text }
            if field == "remotepairing_udid" { deviceUDID = text }
        }

        let verified = try verifyController(identity: identity, key: proved.key)
        try check()
        status(verified
            ? "设备长期身份签名已验证，正在完成配对…"
            : "正在完成配对（兼容 Info-only 身份，未提供长期签名）…")
        try check()

        // M6：本机身份
        let accessoryX = RSDCrypto.hkdfSha512(
            ikm: proved.key,
            salt: Data("Pair-Setup-Accessory-Sign-Salt".utf8),
            info: Data("Pair-Setup-Accessory-Sign-Info".utf8)
        )
        let signed = Bytes.concat(accessoryX, Data(host.identifier.utf8), host.publicKey)
        let signature = try RSDCrypto.ed25519Sign(seed: host.privateKey, message: signed)
        try check()

        let hostInfo = try OPACK.encode(.dictionary([
            ("altIRK", .data(host.hostAltIRK)),
            ("btAddr", .string("11:22:33:44:55:66")),
            ("mac", .data(Data([17, 34, 51, 68, 85, 102]))),
            ("remotepairing_serial_number", .string("AAAAAAAAAAAA")),
            ("accountID", .string(host.identifier)),
            ("remotepairing_udid", .string("")),
            ("model", .string("Mac17,7")),
            ("name", .string(pairingHostName))
        ]))

        let m6 = TLV8.encode([
            TLV8Entry(type: TLV8Type.identifier, data: Data(host.identifier.utf8)),
            TLV8Entry(type: TLV8Type.publicKey, data: host.publicKey),
            TLV8Entry(type: TLV8Type.signature, data: signature),
            TLV8Entry(type: TLV8Type.info, data: hostInfo)
        ])
        let sealed = try RSDCrypto.chachaSeal(key: cipher, nonce: pairingNonce(6), plaintext: m6)
        try check()

        try await send([
            TLV8Entry(type: TLV8Type.encryptedData, data: sealed),
            TLV8Entry(type: TLV8Type.state, data: Data([6]))
        ])
        try check()

        return PairingRecord(
            deviceName: deviceName,
            identifier: host.identifier,
            privateKey: host.privateKey,
            publicKey: host.publicKey,
            altIrk: altIRK,
            hostAltIRK: host.hostAltIRK,
            deviceUDID: deviceUDID,
            pairedAt: Date()
        )
    }
}

private func pairingNonce(_ step: Int) -> Data {
    var nonce = Data(repeating: 0, count: 4)
    nonce.append(Data("PS-Msg0\(step)".utf8))
    return nonce
}

// MARK: - 监听与发布

/// 启动配对监听、广播 Bonjour，并等待设备连进来。
enum PairSetupRunner {
    /// 等待配对的最长期限。
    static let waitingTimeout: TimeInterval = 180
    /// 握手阶段最长期限。
    static let handshakeTimeout: TimeInterval = 90

    static func pairThisDevice(
        host: PairingHostIdentity,
        pin: String = pairingPinlessPIN,
        pinless: Bool = true,
        onStatus: @escaping (String) -> Void = { _ in },
        shouldStop: @escaping () -> Bool = { false }
    ) async throws -> PairingRecord {
        guard pin.count == 6, pin.allSatisfy(\.isNumber) else { throw PairSetupError.invalidMessage("PIN") }
        if pinless, pin != pairingPinlessPIN { throw PairSetupError.invalidMessage("免输码 PIN") }

        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        if let tcp = parameters.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
        }

        let listener = try NWListener(using: parameters, on: .any)
        // 广播时必须把 name 覆盖成 pairingHostName：BonjourTXT.pairing 里的
        // "Scripting WLOC" 是源项目的基线值，源实现在 pair_setup.ts 里用
        // { ...pairingTXT(...), name: HOST_NAME } 覆盖。漏掉这步会让系统的
        // 开发者配对页面显示「Pair with Scripting WLOC」而非本项目名。
        let txt = try BonjourTXT.pairing(identifier: host.identifier, hostAltIRK: host.hostAltIRK)
            .map { $0.0 == "name" ? ("name", pairingHostName) : $0 }
        listener.service = NWListener.Service(
            name: host.identifier,
            type: pairingServiceType,
            txtRecord: BonjourTXT.encode(txt)
        )
        listener.service?.noAutoRename = true

        let queue = DispatchQueue(label: "tf-relay.pairing")
        let state = PairingRunnerState()
        let stop = { shouldStop() || state.isCancelled }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<PairingRecord, Error>) in
                state.continuation = continuation

                listener.stateUpdateHandler = { listenerState in
                    switch listenerState {
                    case .ready:
                        guard let port = listener.port?.rawValue else {
                            state.fail(PairSetupError.listenerFailed("没有有效的配对监听端口"))
                            return
                        }
                        state.port = port
                        onStatus("免输码配对已就绪，请在系统设置中选择「与 \(pairingHostName) 配对」并确认，无需输入六位码")
                    case .failed(let error):
                        state.fail(PairSetupError.listenerFailed(error.localizedDescription))
                    case .waiting(let error):
                        onStatus("配对监听等待中：\(error.localizedDescription)")
                    default:
                        break
                    }
                }

                listener.newConnectionHandler = { connection in
                    guard state.claimConnection() else {
                        connection.cancel()
                        return
                    }
                    let stream = TCPByteStream.wrap(connection, queue: queue)
                    let socket = RPPairingSocket(stream: stream, originatedBy: "device")
                    Task {
                        do {
                            try state.checkalive(stop)
                            onStatus("正在与设备安全配对…")
                            let record = try await PairSetup.acceptPairing(
                                socket: socket,
                                host: host,
                                pin: pin,
                                pinless: pinless,
                                check: { try state.checkalive(stop) },
                                status: onStatus
                            )
                            state.succeed(record)
                        } catch {
                            state.fail(error)
                        }
                        await socket.close()
                    }
                }

                listener.start(queue: queue)

                // 等待期必须轮询 shouldStop：它只在设备连上之后才会被检查，
                // 而 withTaskCancellationHandler 只响应任务取消、不响应 shouldStop。
                // 不轮询的话，用户点「取消」后要等满 waitingTimeout 才退出。
                let deadline = Date().addingTimeInterval(waitingTimeout)
                func pollStop() {
                    guard !state.isCancelled else { return }
                    if stop() {
                        state.cancel()
                        return
                    }
                    if Date() >= deadline {
                        state.fail(PairSetupError.timeout("等待配对"))
                        return
                    }
                    queue.asyncAfter(deadline: .now() + 0.25) { pollStop() }
                }
                queue.asyncAfter(deadline: .now() + 0.25) { pollStop() }

                state.cleanup = {
                    listener.cancel()
                }
            }
        } onCancel: {
            state.cancel()
        }
    }
}

/// 配对运行期共享状态：确保 continue 只发生一次，并统一清理监听。
private final class PairingRunnerState: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false
    private var connectionClaimed = false

    var continuation: CheckedContinuation<PairingRecord, Error>?
    var cleanup: (() -> Void)?
    var port: UInt16 = 0

    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return finished
    }

    func claimConnection() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if connectionClaimed || finished { return false }
        connectionClaimed = true
        return true
    }

    func checkalive(_ stop: () -> Bool) throws {
        if stop() { throw PairSetupError.cancelled }
    }

    func succeed(_ record: PairingRecord) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        let pending = continuation
        continuation = nil
        let clean = cleanup
        lock.unlock()
        clean?()
        pending?.resume(returning: record)
    }

    func fail(_ error: Error) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        let pending = continuation
        continuation = nil
        let clean = cleanup
        lock.unlock()
        clean?()
        pending?.resume(throwing: error)
    }

    func cancel() {
        fail(PairSetupError.cancelled)
    }
}