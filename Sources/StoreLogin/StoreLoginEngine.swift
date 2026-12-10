import Foundation

// MARK: - 登录引擎

// 对应源项目 src/accounts/login/native.ts 的主流程：
//   1. 起 WASM 运行时拿 AMD 头
//   2. 用同一个 GUID 与密码 + 验证码构造 plist，交给运行时算 SAP 签名
//   3. POST /auth/v1/native；若设备要求 SP 验证，走 otp/1.5/finish 后再签一次
//   4. 解析 Apple plist 结果：补码 / 拒绝 / 成功
//   5. 成功后收集 CK（cookie + storefront）、AMD、GUID 与 kbSync
//
// 密码与验证码只在本次调用里存在，不落盘、不进日志。

@MainActor
enum StoreLoginEngine {
    /// 设备要求额外验证后仍失败时的提示。
    static let unexpectedAMD = "商店要求额外设备验证，请稍后再试"

    static func performLogin(
        credentials: AccountCredentials,
        progress: @escaping @Sendable (String) -> Void
    ) async throws -> LoginMaterials {
        let code = credentials.verificationCode?.trimmingCharacters(in: .whitespaces) ?? ""
        if !code.isEmpty, code.count != 6 || !code.allSatisfy(\.isNumber) { throw StoreLoginError.transport("请输入六位数字验证码") }
        guard !credentials.appleId.trimmingCharacters(in: .whitespaces).isEmpty, !credentials.password.isEmpty else {
            throw StoreLoginError.transport("请输入账号和密码")
        }

        let identity = LoginIdentity.loadOrCreate()
        let savedState = Keychain.read(account: KeychainKey.amdState)
            .flatMap { try? JSONSerialization.jsonObject(with: $0) }

        let runtime = try WebLoginRuntime(
                stateStore: { state in
                    guard let data = try? JSONSerialization.data(withJSONObject: state) else { return false }
                    return Keychain.write(data, account: KeychainKey.amdState)
                },
                sapNetwork: { url, method, body in
                    try await sapRequest(url: url, method: method, body: body)
                }
            )

        do {
            progress("准备登录运行时")
            try await runtime.start(identity: identity, savedState: savedState)

            // 与源实现相同的登录载荷：密码与验证码拼接成 password。
            let payload = LoginPlist.Value.dictionary([
                ("createSession", .bool(true)),
                ("credentialSource", .int(2)),
                ("guid", .string(identity.guid)),
                ("isSilentAuthentication", .bool(false)),
                ("password", .string(credentials.password + code)),
                ("rmp", .string("0")),
                ("appleId", .string(credentials.appleId.trimmingCharacters(in: .whitespaces))),
                ("passwordSettings", .dictionary([("free", .string("always")), ("paid", .string("always"))]))
            ])
            let body = try LoginPlist.encode(payload)

            progress("生成设备凭据")
            guard let amd = try await runtime.invoke("headers") as? [String: String] else {
                throw StoreTransportError.missingAMDMaterial
            }
            guard !amd.isEmpty else { throw StoreTransportError.missingAMDMaterial }

            progress("提交登录请求")
            let signature = try await runtime.invoke("sign", body.base64EncodedString()) as? String
            guard let signature else { throw StoreLoginError.transport("设备签名生成失败") }

            var headers = StoreLoginProfile.headers
            headers.merge(amd) { _, new in new }
            headers["X-Apple-ActionSignature"] = signature

            var response = try await transport(url: StoreLoginProfile.endpoint, headers: headers, body: body)

            // 设备验证（SP）分支。
            if response.headers["x-apple-amd-action"] == "SP" {
                progress("完成设备验证")
                guard let challenge = response.headers["x-apple-amd-data"], !challenge.isEmpty else {
                    throw StoreLoginError.transport("商店设备验证缺少挑战参数")
                }
                let started = try await startSP(runtime, challenge)
                let finishBody = try LoginPlist.encode(.dictionary([
                    ("clientData", .string(started.clientData)),
                    ("guid", .string(identity.guid))
                ]))
                let finishURL = URL(string: "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish")!
                let finish = try await transport(url: finishURL, headers: StoreLoginProfile.headers, body: finishBody)
                guard !finish.bodyBase64.isEmpty else {
                    throw StoreLoginError.transport("商店设备验证返回空响应，尚未完成验证，请稍后重试")
                }
                let reply = try await decode(runtime, finish.bodyBase64)
                guard let settingInfo = reply["settingInfo"] as? String, !settingInfo.isEmpty,
                      let transportKey = reply["transportKey"] as? String, !transportKey.isEmpty else {
                    throw StoreLoginError.transport("商店设备验证响应不完整")
                }
                try await finishSP(runtime, session: started.session, settingInfo: settingInfo, transportKey: transportKey)

                guard let refreshed = try await runtime.invoke("headers") as? [String: String], !refreshed.isEmpty else {
                    throw StoreLoginError.transport("商店设备验证未完成")
                }
                headers.merge(refreshed) { _, new in new }
                let resign = try await runtime.invoke("sign", body.base64EncodedString()) as? String
                guard let resign else { throw StoreLoginError.transport("设备签名生成失败") }
                headers["X-Apple-ActionSignature"] = resign
                response = try await transport(url: StoreLoginProfile.endpoint, headers: headers, body: body)
            }

            if response.headers["x-apple-amd-action"] != nil {
                throw StoreLoginError.transport(unexpectedAMD)
            }
            guard !response.bodyBase64.isEmpty else {
                throw StoreLoginError.transport("商店返回空的登录响应（HTTP 200），尚未完成账号验证，请稍后重试")
            }

            let decoded = try await decode(runtime, response.bodyBase64)
            let result = StoreLoginResult(decoded: decoded)
            try validate(result, submittedCode: !code.isEmpty, decoded: decoded)
            guard let amdFinal = try await runtime.invoke("headers") as? [String: String] ?? Optional(amd) else {
                throw StoreLoginError.transport("商店登录缺少设备凭据")
            }

            let materials = try materials(from: response, decoded: decoded, identity: identity, amd: amdFinal)
            let kbSync = try await runtime.invoke("kbSync", "\"\(materials.ck.dsId)\"") as? String
            guard let kbSync, isBase64(kbSync) else {
                throw StoreLoginError.transport("下载凭据生成失败，请重新登录")
            }

            var complete = materials
            complete.kbSync = kbSync
            progress("登录完成")
            runtime.close()
            return complete
        } catch {
            runtime.close()
            if let failure = error as? StoreLoginError { throw failure }
            if let failure = error as? StoreTransportError, case .missingAMDMaterial = failure {
                throw StoreLoginError.transport(failure.localizedDescription)
            }
            throw StoreLoginError.transport(error.localizedDescription)
        }
    }

    // MARK: 判定

    private static func validate(_ result: StoreLoginResult, submittedCode: Bool, decoded: [String: Any]) throws {
        if result.verificationRequired {
            if submittedCode { throw StoreLoginError.rejected("商店未接受本次验证码，请检查是否仍有效", false, nil) }
            throw StoreLoginError.verificationRequired
        }
        if result.rejected {
            // /native 的 -5000 同时用于错误凭据与已发送验证码，不能据此自动进入验证。
            let failureType = String(describing: decoded["failureType"] ?? "")
            throw StoreLoginError.rejected(
                StoreLoginResponse.rejectionMessage(decoded),
                !submittedCode && failureType == "-5000",
                failureType.isEmpty ? nil : failureType
            )
        }
    }

    // MARK: 材料

    private static func materials(
        from response: StoreResponse,
        decoded: [String: Any],
        identity: LoginIdentity,
        amd: [String: String]
    ) throws -> LoginMaterials {
        let account = decoded["accountInfo"] as? [String: Any]
        guard let appleId = account?["appleId"] as? String,
              !appleId.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw StoreLoginError.transport("商店未返回有效用户名，尚未确认登录成功")
        }

        var cookies: [String: String] = [:]
        for cookie in response.cookies where cookie.domain == ".apple.com" && cookie.path == "/" {
            if let expires = cookie.expires, expires.timeIntervalSinceNow <= 0 { continue }
            cookies[cookie.name] = cookie.value
        }
        guard cookies.keys.contains(where: { $0.lowercased().hasPrefix("mz_at_ssl-") }) else {
            throw StoreLoginError.transport("商店未返回有效登录 Cookie")
        }

        let dsidCandidates: [Any?] = [
            decoded["dsPersonId"], decoded["dsId"], account?["dsPersonId"],
            response.headers["x-dsid"], cookies["X-Dsid"]
        ]
        let dsidText = dsidCandidates
            .compactMap { $0 }
            .map { String(describing: $0).trimmingCharacters(in: .whitespaces) }
            .first { !$0.isEmpty }
        guard let dsid = dsidText, dsid.allSatisfy(\.isNumber), dsid.first != "0" else {
            throw StoreLoginError.transport("登录响应缺少账号编号")
        }

        let storefront = response.headers["x-set-apple-store-front"] ?? response.headers["x-apple-request-store-front"] ?? ""
        guard storefront.range(of: "^[0-9]+-\\S+$", options: .regularExpression) != nil else {
            throw StoreLoginError.transport("商店未返回完整的地区标识")
        }

        guard let machine = amd["X-Apple-AMD-M"], let otp = amd["X-Apple-AMD"], !machine.isEmpty, !otp.isEmpty else {
            throw StoreLoginError.transport("商店登录缺少设备凭据")
        }

        return LoginMaterials(
            appleId: appleId.trimmingCharacters(in: .whitespaces),
            guid: identity.guid,
            device: StoreLoginProfile.device,
            ck: StoreCookieBundle(dsId: dsid, storeFrontIdentifier: storefront, storeCookies: cookies),
            amd: AMDHeaders(machine: machine, oneTimePassword: otp)
        )
    }

    // MARK: 运行时包装

    private struct SPStart {
        var clientData: String
        var session: Any
    }

    private static func startSP(_ runtime: WebLoginRuntime, _ challenge: String) async throws -> SPStart {
        let quoted = "\"" + challenge.replacingOccurrences(of: "\"", with: "\\\"") + "\""
        guard let value = try await runtime.invoke("start", quoted) as? [String: Any],
              let cpim = value["cpimBase64"] as? String, !cpim.isEmpty,
              let session = value["session"] else {
            throw StoreLoginError.transport("设备验证挑战无法完成")
        }
        return SPStart(clientData: cpim, session: session)
    }

    private static func finishSP(_ runtime: WebLoginRuntime, session: Any, settingInfo: String, transportKey: String) async throws {
        guard let payload = try? JSONSerialization.data(withJSONObject: [
            "session": session,
            "settingInfoBase64": settingInfo,
            "transportKeyBase64": transportKey
        ]) else {
            throw StoreLoginError.transport("设备验证响应不完整")
        }
        _ = try await runtime.invoke("finish", String(decoding: payload, as: UTF8.self))
    }

    private static func decode(_ runtime: WebLoginRuntime, _ bodyBase64: String) async throws -> [String: Any] {
        let quoted = "\"" + bodyBase64 + "\""
        guard let value = try await runtime.invoke("decode", quoted) as? [String: Any] else {
            throw StoreLoginError.transport("商店响应无法解析")
        }
        return value
    }

    private static func isBase64(_ text: String) -> Bool {
        text.range(of: "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$", options: .regularExpression) != nil
    }

    // MARK: 网络

    private static func transport(url: URL, headers: [String: String], body: Data) async throws -> StoreResponse {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        for (key, value) in headers { request.setValue(value, forHTTPHeaderField: key) }
        request.httpBody = body

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch let error as URLError where error.code == .cancelled {
            throw StoreLoginError.cancelled
        } catch {
            throw StoreTransportError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw StoreTransportError.network("无效响应")
        }

        if http.statusCode == 429 {
            let retry = StoreLoginResponse.retryAfter(http.value(forHTTPHeaderField: "retry-after") ?? "")
            throw StoreLoginError.rateLimited(retry ?? 30, "商店限制登录，请稍后重试")
        }
        guard http.statusCode == 200 else {
            throw StoreLoginError.transport("商店登录请求失败（\(http.statusCode)）")
        }

        var headersOut: [String: String] = [:]
        for (key, value) in http.allHeaderFields {
            headersOut[String(describing: key).lowercased()] = String(describing: value)
        }

        var cookies: [(name: String, value: String, domain: String, path: String, expires: Date?)] = []
        if let url = http.url, let stored = HTTPCookieStorage.shared.cookies(for: url) {
            for cookie in stored {
                cookies.append((cookie.name, cookie.value, cookie.domain, cookie.path, cookie.expiresDate))
            }
        }

        return StoreResponse(
            status: http.statusCode,
            headers: headersOut,
            cookies: cookies,
            bodyBase64: data.base64EncodedString()
        )
    }

    private static func sapRequest(url: String, method: String, body: Data?) async throws -> (Int, Data) {
        guard let target = URL(string: url), StoreLoginProfile.sapSetupURLs.contains(url) else {
            throw StoreTransportError.network("登录运行时网络请求无效")
        }
        var request = URLRequest(url: target)
        request.httpMethod = method
        request.timeoutInterval = 30
        request.setValue("application/x-plist", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        return (status, data)
    }
}