import XCTest
@testable import TFRelay

/// 密码学原语、配对协议判定、启动载荷三处的离线测试。
final class CoreProtocolTests: XCTestCase {

    // MARK: - 密码学原语

    func testHKDFIsDeterministicAndLengthCorrect() {
        let ikm = Data(repeating: 0x0B, count: 32)
        let salt = Data("salt".utf8)
        let info = Data("info".utf8)
        let first = RSDCrypto.hkdfSha512(ikm: ikm, salt: salt, info: info)
        let second = RSDCrypto.hkdfSha512(ikm: ikm, salt: salt, info: info)
        XCTAssertEqual(first, second)
        XCTAssertEqual(first.count, 32, "默认输出 32 字节")
        XCTAssertEqual(RSDCrypto.hkdfSha512(ikm: ikm, salt: salt, info: info, length: 64).count, 64)
    }

    func testHKDFDependsOnAllInputs() {
        let ikm = Data(repeating: 0x0B, count: 32)
        let base = RSDCrypto.hkdfSha512(ikm: ikm, salt: Data(), info: Data("a".utf8))
        XCTAssertNotEqual(base, RSDCrypto.hkdfSha512(ikm: ikm, salt: Data(), info: Data("b".utf8)))
        XCTAssertNotEqual(base, RSDCrypto.hkdfSha512(ikm: ikm, salt: Data("s".utf8), info: Data("a".utf8)))
        XCTAssertNotEqual(base, RSDCrypto.hkdfSha512(ikm: Data(repeating: 0x0C, count: 32), salt: Data(), info: Data("a".utf8)))
    }

    /// 空 salt 等价于 RFC 5869 的「不提供 salt」，与全零 salt 结果相同。
    func testHKDFEmptySaltEqualsZeroSalt() {
        let ikm = Data(repeating: 0x11, count: 16)
        let info = Data("x".utf8)
        let empty = RSDCrypto.hkdfSha512(ikm: ikm, salt: Data(), info: info)
        let zeros = RSDCrypto.hkdfSha512(ikm: ikm, salt: Data(repeating: 0, count: 64), info: info)
        XCTAssertEqual(empty, zeros)
    }

    func testX25519AgreementIsSymmetric() throws {
        let alice = RSDCrypto.generateX25519()
        let bob = RSDCrypto.generateX25519()
        let ab = try RSDCrypto.x25519SharedSecret(privateKey: alice.privateKey, peerPublicKey: bob.publicKey)
        let ba = try RSDCrypto.x25519SharedSecret(privateKey: bob.privateKey, peerPublicKey: alice.publicKey)
        XCTAssertEqual(ab, ba, "双方协商结果必须一致")
        XCTAssertEqual(ab.count, 32)
        XCTAssertTrue(ab.contains { $0 != 0 })
    }

    func testX25519RejectsBadPublicKeyLength() {
        let key = RSDCrypto.generateX25519()
        for bad in [Data(), Data(repeating: 0x01, count: 31), Data(repeating: 0x01, count: 33)] {
            XCTAssertThrowsError(try RSDCrypto.x25519SharedSecret(privateKey: key.privateKey, peerPublicKey: bad))
        }
    }

    /// 全零公钥是低阶点，协商结果全零，必须拒绝。
    func testX25519RejectsLowOrderPoint() throws {
        let key = RSDCrypto.generateX25519()
        let lowOrder = Data(repeating: 0, count: 32)
        XCTAssertThrowsError(try RSDCrypto.x25519SharedSecret(privateKey: key.privateKey, peerPublicKey: lowOrder))
    }

    func testX25519PrivateKeyRoundTrip() throws {
        let seed = RSDCrypto.randomBytes(32)
        let key = try RSDCrypto.x25519PrivateKey(from: seed)
        XCTAssertEqual(key.rawRepresentation, seed)
        XCTAssertThrowsError(try RSDCrypto.x25519PrivateKey(from: Data(repeating: 0, count: 16)))
    }

    func testEd25519SignAndVerify() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let publicKey = try RSDCrypto.ed25519PublicKey(seed: seed)
        XCTAssertEqual(publicKey.count, 32)
        let message = Data("pair-verify".utf8)
        let signature = try RSDCrypto.ed25519Sign(seed: seed, message: message)
        XCTAssertEqual(signature.count, 64)
        XCTAssertTrue(RSDCrypto.ed25519Verify(publicKey: publicKey, message: message, signature: signature))
    }

    func testEd25519RejectsTamperedMessage() throws {
        let seed = Data(repeating: 0x42, count: 32)
        let publicKey = try RSDCrypto.ed25519PublicKey(seed: seed)
        let signature = try RSDCrypto.ed25519Sign(seed: seed, message: Data("a".utf8))
        XCTAssertFalse(RSDCrypto.ed25519Verify(publicKey: publicKey, message: Data("b".utf8), signature: signature))
        XCTAssertFalse(RSDCrypto.ed25519Verify(publicKey: publicKey, message: Data("a".utf8), signature: Data(repeating: 0, count: 64)))
    }

    func testEd25519RejectsBadSeedLength() {
        XCTAssertThrowsError(try RSDCrypto.ed25519Sign(seed: Data(repeating: 0, count: 16), message: Data()))
        XCTAssertThrowsError(try RSDCrypto.ed25519PublicKey(seed: Data(repeating: 0, count: 31)))
    }

    func testEd25519VerifyRejectsBadPublicKey() {
        XCTAssertFalse(RSDCrypto.ed25519Verify(publicKey: Data(), message: Data(), signature: Data(repeating: 0, count: 64)))
    }

    func testChaChaPolyRoundTrip() throws {
        let key = RSDCrypto.randomBytes(32)
        let nonce = RSDCrypto.randomBytes(12)
        let plaintext = Data("配对载荷".utf8)
        let sealed = try RSDCrypto.chachaSeal(key: key, nonce: nonce, plaintext: plaintext)
        XCTAssertEqual(sealed.count, plaintext.count + 16, "密文后跟 16 字节标签")
        XCTAssertEqual(try RSDCrypto.chachaOpen(key: key, nonce: nonce, ciphertext: sealed), plaintext)
    }

    func testChaChaPolyRejectsTamperedCiphertext() throws {
        let key = RSDCrypto.randomBytes(32)
        let nonce = RSDCrypto.randomBytes(12)
        var sealed = try RSDCrypto.chachaSeal(key: key, nonce: nonce, plaintext: Data("x".utf8))
        sealed[sealed.startIndex] ^= 0xFF
        XCTAssertThrowsError(try RSDCrypto.chachaOpen(key: key, nonce: nonce, ciphertext: sealed))
    }

    func testChaChaPolyRejectsWrongKeyOrNonce() throws {
        let key = RSDCrypto.randomBytes(32)
        let nonce = RSDCrypto.randomBytes(12)
        let sealed = try RSDCrypto.chachaSeal(key: key, nonce: nonce, plaintext: Data("x".utf8))
        XCTAssertThrowsError(try RSDCrypto.chachaOpen(key: RSDCrypto.randomBytes(32), nonce: nonce, ciphertext: sealed))
        XCTAssertThrowsError(try RSDCrypto.chachaOpen(key: key, nonce: RSDCrypto.randomBytes(12), ciphertext: sealed))
    }

    func testChaChaPolyRejectsBadLengths() {
        XCTAssertThrowsError(try RSDCrypto.chachaSeal(key: Data(repeating: 0, count: 16), nonce: Data(repeating: 0, count: 12), plaintext: Data()))
        XCTAssertThrowsError(try RSDCrypto.chachaSeal(key: Data(repeating: 0, count: 32), nonce: Data(repeating: 0, count: 8), plaintext: Data()))
        // 密文短于标签长度。
        XCTAssertThrowsError(try RSDCrypto.chachaOpen(key: Data(repeating: 0, count: 32), nonce: Data(repeating: 0, count: 12), ciphertext: Data(repeating: 0, count: 8)))
    }

    func testRandomBytesLengthAndUniqueness() {
        XCTAssertEqual(RSDCrypto.randomBytes(0).count, 0)
        XCTAssertEqual(RSDCrypto.randomBytes(32).count, 32)
        XCTAssertNotEqual(RSDCrypto.randomBytes(32), RSDCrypto.randomBytes(32))
    }

    // MARK: - PairSetup 判定

    private func handshakeRequest(version: Int = 26, minimum: Int? = 8, attemptPairVerify: Bool? = nil) -> [String: Any] {
        var body: [String: Any] = ["wireProtocolVersion": version]
        if let minimum { body["minimumSupportedWireProtocolVersion"] = minimum }
        if let attemptPairVerify { body["hostOptions"] = ["attemptPairVerify": attemptPairVerify] }
        let inner: [String: Any] = ["handshake": ["_0": body]]
        let middle: [String: Any] = ["_0": inner]
        return ["request": middle]
    }

    func testHandshakeResponseDeclaresCapabilities() throws {
        let response = try PairSetup.handshakeResponse(handshakeRequest(), pinless: true)
        guard let wrapper = response["response"] as? [String: Any],
              let inner = wrapper["_1"] as? [String: Any],
              let handshake = inner["handshake"] as? [String: Any],
              let body = handshake["_0"] as? [String: Any],
              let options = body["deviceOptions"] as? [String: Any] else {
            return XCTFail("响应结构不符")
        }
        XCTAssertEqual(body["wireProtocolVersion"] as? Int, 26)
        XCTAssertEqual(options["allowsPairSetup"] as? Bool, true)
        XCTAssertEqual(options["allowsPinlessPairing"] as? Bool, true)
        XCTAssertEqual(options["allowsIncomingTunnelConnections"] as? Bool, false)
    }

    func testHandshakeRejectsLowVersion() {
        XCTAssertThrowsError(try PairSetup.handshakeResponse(handshakeRequest(version: 7), pinless: true))
    }

    func testHandshakeRejectsIncompatibleMinimum() {
        // minimum 大于本机版本，或超过 26 都拒绝。
        XCTAssertThrowsError(try PairSetup.handshakeResponse(handshakeRequest(version: 9, minimum: 20), pinless: true))
        XCTAssertThrowsError(try PairSetup.handshakeResponse(handshakeRequest(version: 26, minimum: 27), pinless: true))
    }

    /// 本机只支持设备发起的首次 PIN 配对，不接受 attemptPairVerify。
    func testHandshakeRejectsAttemptPairVerify() {
        XCTAssertThrowsError(try PairSetup.handshakeResponse(handshakeRequest(attemptPairVerify: true), pinless: true))
    }

    func testHandshakeRejectsMalformedRequest() {
        XCTAssertThrowsError(try PairSetup.handshakeResponse(nil, pinless: true))
        XCTAssertThrowsError(try PairSetup.handshakeResponse([:], pinless: true))
        XCTAssertThrowsError(try PairSetup.handshakeResponse(["request": "x"], pinless: true))
    }

    private func pairingEvent(kind: String? = "setupManualPairing", startNewSession: Bool? = false, data: String) -> [String: Any] {
        var payload: [String: Any] = ["data": data]
        if let kind { payload["kind"] = kind }
        if let startNewSession { payload["startNewSession"] = startNewSession }
        let inner: [String: Any] = ["pairingData": ["_0": payload]]
        let middle: [String: Any] = ["_0": inner]
        return ["event": middle]
    }

    private func tlvFor(state: UInt8, extra: [TLV8Entry] = []) -> String {
        var entries = [TLV8Entry(type: TLV8Type.state, data: Data([state]))]
        entries.append(contentsOf: extra)
        return TLV8.encode(entries).base64EncodedString()
    }

    func testPairingMessageAcceptsExpectedState() throws {
        let message = pairingEvent(data: tlvFor(state: 1))
        let tlv = try PairSetup.pairingMessage(message, state: 1)
        XCTAssertEqual(tlv[TLV8Type.state], Data([1]))
    }

    func testPairingMessageRejectsStateMismatch() {
        let message = pairingEvent(data: tlvFor(state: 2))
        XCTAssertThrowsError(try PairSetup.pairingMessage(message, state: 1))
    }

    func testPairingMessageRejectsWrongKind() {
        let message = pairingEvent(kind: "verifyManualPairing", data: tlvFor(state: 1))
        XCTAssertThrowsError(try PairSetup.pairingMessage(message, state: 1))
    }

    /// 只有 M1 允许 startNewSession；后续步骤收到就说明会话被意外重启。
    func testPairingMessageRejectsUnexpectedSessionRestart() {
        let message = pairingEvent(startNewSession: true, data: tlvFor(state: 3))
        XCTAssertThrowsError(try PairSetup.pairingMessage(message, state: 3))
        // M1 允许。
        let m1 = pairingEvent(startNewSession: true, data: tlvFor(state: 1))
        XCTAssertNoThrow(try PairSetup.pairingMessage(m1, state: 1))
    }

    func testPairingMessageRejectsErrorResponse() {
        let data = TLV8.encode([
            TLV8Entry(type: TLV8Type.state, data: Data([1])),
            TLV8Entry(type: TLV8Type.errorResponse, data: Data([2]))
        ]).base64EncodedString()
        XCTAssertThrowsError(try PairSetup.pairingMessage(pairingEvent(data: data), state: 1))
    }

    /// 只支持 PIN Pair-Setup，Method 必须为 0。
    func testPairingMessageRejectsNonPinMethod() {
        let data = TLV8.encode([
            TLV8Entry(type: TLV8Type.state, data: Data([1])),
            TLV8Entry(type: TLV8Type.method, data: Data([1]))
        ]).base64EncodedString()
        XCTAssertThrowsError(try PairSetup.pairingMessage(pairingEvent(data: data), state: 1))
    }

    func testPairingMessageRejectsBadEncoding() {
        for bad in ["", "not base64!!", "AAA"] {
            XCTAssertThrowsError(try PairSetup.pairingMessage(pairingEvent(data: bad), state: 1))
        }
    }

    /// 仅含 Info 的 M5 视为「未提供长期身份」，返回 false 而不是抛错。
    func testVerifyControllerReturnsFalseForInfoOnly() throws {
        XCTAssertFalse(try PairSetup.verifyController(identity: [:], key: Data(repeating: 0x11, count: 64)))
    }

    func testVerifyControllerRejectsIncompleteIdentity() {
        let id = Data("host".utf8)
        let publicKey = Data(repeating: 0x22, count: 32)
        // 缺签名
        XCTAssertThrowsError(try PairSetup.verifyController(
            identity: [TLV8Type.identifier: id, TLV8Type.publicKey: publicKey],
            key: Data(repeating: 0x11, count: 64)
        ))
        // 公钥长度不对
        XCTAssertThrowsError(try PairSetup.verifyController(
            identity: [
                TLV8Type.identifier: id,
                TLV8Type.publicKey: Data(repeating: 0x22, count: 31),
                TLV8Type.signature: Data(repeating: 0x33, count: 64)
            ],
            key: Data(repeating: 0x11, count: 64)
        ))
    }

    func testVerifyControllerRejectsBadSignature() {
        XCTAssertThrowsError(try PairSetup.verifyController(
            identity: [
                TLV8Type.identifier: Data("host".utf8),
                TLV8Type.publicKey: Data(repeating: 0x22, count: 32),
                TLV8Type.signature: Data(repeating: 0x33, count: 64)
            ],
            key: Data(repeating: 0x11, count: 64)
        ))
    }

    func testVerifyControllerAcceptsValidSignature() throws {
        let seed = Data(repeating: 0x44, count: 32)
        let publicKey = try RSDCrypto.ed25519PublicKey(seed: seed)
        let id = Data("host".utf8)
        let key = Data(repeating: 0x11, count: 64)
        let controllerX = RSDCrypto.hkdfSha512(
            ikm: key,
            salt: Data("Pair-Setup-Controller-Sign-Salt".utf8),
            info: Data("Pair-Setup-Controller-Sign-Info".utf8)
        )
        let signature = try RSDCrypto.ed25519Sign(
            seed: seed,
            message: Bytes.concat(controllerX, id, publicKey)
        )
        XCTAssertTrue(try PairSetup.verifyController(
            identity: [
                TLV8Type.identifier: id,
                TLV8Type.publicKey: publicKey,
                TLV8Type.signature: signature
            ],
            key: key
        ))
    }

    // MARK: - 启动载荷

    func testLaunchRequestCarriesServerRoot() throws {
        let request = try TestFlightLauncher.buildRequest(serverRoot: "http://tf-relay.test:8799")
        guard case .dictionary(let pairs) = request else { return XCTFail("载荷应当是字典") }
        func field(_ name: String) -> XpcValue? { pairs.first { $0.key == name }?.value }

        XCTAssertEqual(field("CoreDevice.featureIdentifier")?.stringValue, "com.apple.coredevice.feature.launchapplication")

        guard case .dictionary(let input)? = field("CoreDevice.input"),
              case .dictionary(let options)? = input.first(where: { $0.key == "options" })?.value,
              case .array(let arguments)? = options.first(where: { $0.key == "arguments" })?.value else {
            return XCTFail("缺少 arguments")
        }
        XCTAssertEqual(arguments, [.string("-ServerRoot"), .string("http://tf-relay.test:8799")])
    }

    func testLaunchRequestTargetsTestFlightBundle() throws {
        let request = try TestFlightLauncher.buildRequest(serverRoot: "http://x.test")
        guard case .dictionary(let pairs) = request,
              case .dictionary(let input)? = pairs.first(where: { $0.key == "CoreDevice.input" })?.value,
              case .dictionary(let specifier)? = input.first(where: { $0.key == "applicationSpecifier" })?.value,
              case .dictionary(let bundle)? = specifier.first(where: { $0.key == "bundleIdentifier" })?.value else {
            return XCTFail("缺少 applicationSpecifier")
        }
        XCTAssertEqual(bundle.first { $0.key == "_0" }?.value.stringValue, "com.apple.TestFlight")
    }

    func testLaunchRequestSetsTerminationOptions() throws {
        let request = try TestFlightLauncher.buildRequest(serverRoot: "http://x.test")
        guard case .dictionary(let pairs) = request,
              case .dictionary(let input)? = pairs.first(where: { $0.key == "CoreDevice.input" })?.value,
              case .dictionary(let options)? = input.first(where: { $0.key == "options" })?.value else {
            return XCTFail("缺少 options")
        }
        func option(_ name: String) -> XpcValue? { options.first { $0.key == name }?.value }
        XCTAssertEqual(option("terminateExisting"), .bool(true), "必须终止已有 TestFlight 进程")
        XCTAssertEqual(option("startStopped"), .bool(false))
        XCTAssertEqual(option("standardIOUsesPseudoterminals"), .bool(true))
    }

    /// 每个请求的 device/invocation 标识必须不同，否则设备会当成重复请求。
    func testLaunchRequestUsesUniqueIdentifiers() throws {
        let first = try TestFlightLauncher.buildRequest(serverRoot: "http://x.test")
        let second = try TestFlightLauncher.buildRequest(serverRoot: "http://x.test")
        func identifier(_ value: XpcValue, _ name: String) -> String? {
            guard case .dictionary(let pairs) = value else { return nil }
            return pairs.first { $0.key == name }?.value.stringValue
        }
        XCTAssertNotNil(identifier(first, "CoreDevice.deviceIdentifier"))
        XCTAssertNotEqual(
            identifier(first, "CoreDevice.deviceIdentifier"),
            identifier(second, "CoreDevice.deviceIdentifier")
        )
        XCTAssertNotEqual(
            identifier(first, "CoreDevice.invocationIdentifier"),
            identifier(second, "CoreDevice.invocationIdentifier")
        )
    }

    func testLaunchRequestKeepsCoreDeviceVersion() throws {
        let request = try TestFlightLauncher.buildRequest(serverRoot: "http://x.test")
        guard case .dictionary(let pairs) = request,
              case .dictionary(let version)? = pairs.first(where: { $0.key == "CoreDevice.coreDeviceVersion" })?.value else {
            return XCTFail("缺少 coreDeviceVersion")
        }
        XCTAssertEqual(version.first { $0.key == "stringValue" }?.value.stringValue, "629.3")
        XCTAssertEqual(version.first { $0.key == "originalComponentsCount" }?.value, .int64(2))
    }

    /// 加密请求的序列号 nonce 必须是 12 字节。
    ///
    /// 回归测试（真机「随机数长度无效」）：此前 streamNonce 只返回 8 字节的 u64le，
    /// 而 ChaCha20-Poly1305 要求 12 字节。源实现是 new Uint8Array(12) 再 set(u64le, 0)。
    func testStreamNonceIsTwelveBytes() {
        for sequence: UInt64 in [0, 1, 255, 256, UInt64.max] {
            let nonce = RPPairingTestHooks.streamNonce(sequence)
            XCTAssertEqual(nonce.count, 12, "序列号 \(sequence) 的 nonce 必须是 12 字节")

            // 前 8 字节是 u64le 序列号，后 4 字节补零。
            XCTAssertEqual(nonce.subdata(in: nonce.startIndex ..< nonce.startIndex + 8), Bytes.u64le(sequence))
            XCTAssertEqual(nonce.subdata(in: nonce.startIndex + 8 ..< nonce.startIndex + 12), Data(repeating: 0, count: 4))
        }
    }

    /// pair-verify 的 nonce 也是 12 字节：前 4 字节补零 + 8 字节 PV-Msg0N。
    func testPairVerifyNonceIsTwelveBytes() {
        for step in 1 ... 6 {
            let nonce = RPPairingTestHooks.pairVerifyNonce(step)
            XCTAssertEqual(nonce.count, 12, "步骤 \(step) 的 nonce 必须是 12 字节")
            XCTAssertEqual(nonce.subdata(in: nonce.startIndex + 4 ..< nonce.startIndex + 12), Data("PV-Msg0\(step)".utf8))
        }
    }

    /// 两个 nonce 都必须能被 ChaChaPoly 接受（长度非法会抛 invalidNonce）。
    func testNoncesAcceptedByChaCha() throws {
        let key = Data(repeating: 0x42, count: 32)
        let streamNonce = RPPairingTestHooks.streamNonce(7)
        let verifyNonce = RPPairingTestHooks.pairVerifyNonce(3)
        XCTAssertNoThrow(try RSDCrypto.chachaSeal(key: key, nonce: streamNonce, plaintext: Data("x".utf8)))
        XCTAssertNoThrow(try RSDCrypto.chachaSeal(key: key, nonce: verifyNonce, plaintext: Data("x".utf8)))
    }

}