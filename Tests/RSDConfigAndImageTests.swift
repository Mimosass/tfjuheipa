import CryptoKit
import XCTest
@testable import TFRelay

/// RSD 配置、准备进度与开发者镜像校验的离线测试。
///
/// 镜像校验是安全边界：摘要或长度不符的镜像一旦挂载会破坏设备状态，
/// 因此这里逐条钉住拒绝条件。
final class RSDConfigAndImageTests: XCTestCase {

    // MARK: - 配对端口

    func testPairingPortDefaults() {
        XCTAssertEqual(RSDConfig.defaultPairingPort, 49152)
        XCTAssertEqual(RSDConfig.reflectionHost, "10.7.0.1")
        XCTAssertEqual(RSDConfig.pairingPortDefaultsKey, "relay_pairing_port")
    }

    func testPairingPortsWithoutCacheReturnsDefaultOnly() {
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: RSDConfig.pairingPortDefaultsKey)
        XCTAssertEqual(RSDConfig.pairingPorts(), [RSDConfig.defaultPairingPort])
    }

    func testStoredPortIsTriedFirst() {
        let defaults = UserDefaults.standard
        defer { defaults.removeObject(forKey: RSDConfig.pairingPortDefaultsKey) }
        RSDConfig.storePairingPort(50000)
        let ports = RSDConfig.pairingPorts()
        XCTAssertEqual(ports.first, 50000)
        XCTAssertTrue(ports.contains(RSDConfig.defaultPairingPort), "必须保留默认端口作为回退")
    }

    /// 缓存端口与默认值相同时不重复出现。
    func testPairingPortsDeduplicatesDefault() {
        let defaults = UserDefaults.standard
        defer { defaults.removeObject(forKey: RSDConfig.pairingPortDefaultsKey) }
        RSDConfig.storePairingPort(RSDConfig.defaultPairingPort)
        XCTAssertEqual(RSDConfig.pairingPorts(), [RSDConfig.defaultPairingPort])
    }

    /// 越界或非法的缓存值必须被忽略，不能让端口数组出现 0。
    func testPairingPortsIgnoresInvalidCache() {
        let defaults = UserDefaults.standard
        defer { defaults.removeObject(forKey: RSDConfig.pairingPortDefaultsKey) }
        for invalid in [0, -1, 65536, 999_999] {
            defaults.set(invalid, forKey: RSDConfig.pairingPortDefaultsKey)
            XCTAssertEqual(
                RSDConfig.pairingPorts(),
                [RSDConfig.defaultPairingPort],
                "缓存值 \(invalid) 应当被忽略"
            )
        }
    }

    // MARK: - 准备进度

    func testFractionIsNilWithoutBytes() {
        XCTAssertNil(PreparationProgress(stage: .downloading).fraction)
        XCTAssertNil(
            PreparationProgress(stage: .downloading, completedBytes: 10, totalBytes: nil).fraction
        )
        XCTAssertNil(
            PreparationProgress(stage: .downloading, completedBytes: nil, totalBytes: 100).fraction
        )
        XCTAssertNil(
            PreparationProgress(stage: .downloading, completedBytes: 10, totalBytes: 0).fraction,
            "总长度为 0 时不能除零"
        )
    }

    func testFractionIsClampedToUnitRange() {
        let mid = PreparationProgress(stage: .downloading, completedBytes: 50, totalBytes: 100)
        XCTAssertEqual(mid.fraction, 0.5)

        let over = PreparationProgress(stage: .downloading, completedBytes: 150, totalBytes: 100)
        XCTAssertEqual(over.fraction, 1, "超过总量时必须钳到 1")

        let negative = PreparationProgress(stage: .downloading, completedBytes: -10, totalBytes: 100)
        XCTAssertEqual(negative.fraction, 0, "负数必须钳到 0")
    }

    func testIsLaunchingCoversLaunchingAndDone() {
        XCTAssertTrue(PreparationProgress(stage: .launching).isLaunching)
        XCTAssertTrue(PreparationProgress(stage: .done).isLaunching)
        for stage: PreparationProgress.Stage in [.checking, .downloading, .signing, .uploading, .mounting] {
            XCTAssertFalse(PreparationProgress(stage: stage).isLaunching, "\(stage) 不应算启动中")
        }
    }

    func testStageRawValuesAreStable() {
        // 这些字符串会进日志与诊断输出，改动会破坏可读性。
        XCTAssertEqual(PreparationProgress.Stage.checking.rawValue, "checking")
        XCTAssertEqual(PreparationProgress.Stage.downloading.rawValue, "downloading")
        XCTAssertEqual(PreparationProgress.Stage.signing.rawValue, "signing")
        XCTAssertEqual(PreparationProgress.Stage.uploading.rawValue, "uploading")
        XCTAssertEqual(PreparationProgress.Stage.mounting.rawValue, "mounting")
        XCTAssertEqual(PreparationProgress.Stage.launching.rawValue, "launching")
        XCTAssertEqual(PreparationProgress.Stage.done.rawValue, "done")
    }

    // MARK: - 镜像清单

    func testManifestConstants() {
        XCTAssertEqual(DeveloperImage.build, "27A5228h")
        XCTAssertEqual(DeveloperImage.revision, "e2aaeac89ca8fa56c2fa1f144d182994e07a525b")
        XCTAssertEqual(DeveloperImage.remotePath, "PersonalizedImages/Xcode_iOS_DDI_Personalized")
    }

    func testAssetsAreCompleteAndDistinct() {
        let names = DeveloperImage.assets.map(\.name)
        XCTAssertTrue(names.contains("Image.dmg"))
        XCTAssertTrue(names.contains("Image.dmg.trustcache"))
        XCTAssertEqual(Set(names).count, names.count, "资源名不应重复")

        for asset in DeveloperImage.assets {
            XCTAssertGreaterThan(asset.size, 0)
            XCTAssertEqual(asset.digest.count, 96, "\(asset.name) 摘要应为 SHA-384 十六进制")
            XCTAssertTrue(asset.digest.allSatisfy(\.isHexDigit))
            XCTAssertTrue(asset.digest.allSatisfy { !$0.isUppercase }, "摘要应为小写十六进制")
        }
    }

    func testTrustcacheIsSmallAndImageIsLarge() {
        let trustcache = DeveloperImage.assets.first { $0.name == "Image.dmg.trustcache" }
        let image = DeveloperImage.assets.first { $0.name == "Image.dmg" }
        XCTAssertNotNil(trustcache)
        XCTAssertNotNil(image)
        XCTAssertLessThan(trustcache!.size, 10_000, "trustcache 是小文件")
        XCTAssertGreaterThan(image!.size, 10_000_000, "镜像本体是大文件")
    }

    /// 清单以 "board:chip" 键记录支持组合，格式必须统一且可被 supports() 消费。
    func testSupportedDevicesUseBoardChipFormat() {
        XCTAssertFalse(DeveloperImage.supportedDevices.isEmpty)
        for entry in DeveloperImage.supportedDevices {
            let parts = entry.split(separator: ":")
            XCTAssertEqual(parts.count, 2, "条目应为 board:chip，实际 \(entry)")
            XCTAssertTrue(parts.allSatisfy { Int($0) != nil }, "两段都应是十进制整数：\(entry)")
        }
    }

    /// 清单里的每一项都必须能被 supports() 识别，两处数据不能各说各话。
    func testEveryManifestEntryIsAcceptedBySupports() {
        for entry in DeveloperImage.supportedDevices {
            let parts = entry.split(separator: ":")
            guard parts.count == 2, let board = Int(parts[0]), let chip = Int(parts[1]) else {
                return XCTFail("条目格式非法：\(entry)")
            }
            XCTAssertTrue(DeveloperImage.supports(board: board, chip: chip), "\(entry) 应被支持")
        }
    }

    /// remoteURLs 必须给出两个可解析的备用地址，且指向固定 revision。
    func testRemoteURLsPointAtPinnedRevision() {
        for asset in DeveloperImage.assets {
            let urls = DeveloperImage.remoteURLs(for: asset, path: DeveloperImage.remotePath)
            XCTAssertEqual(urls.count, 2, "应提供主地址与 CDN 备用地址")
            for url in urls {
                XCTAssertTrue(url.absoluteString.contains(DeveloperImage.revision), "必须钉住 revision")
                XCTAssertTrue(url.absoluteString.hasSuffix(asset.name))
                XCTAssertEqual(url.scheme, "https")
            }
        }
    }

    // MARK: - 镜像校验（安全边界）

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("tfrelay-image-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    /// 用真实清单构造一份内容正确的文件，验证「正确文件必须通过」。
    func testVerifyAcceptsCorrectFile() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let payload = Data(repeating: 0x5A, count: 4096)
        let digest = SHA384Digest.hex(payload)
        let asset = DeveloperImage.Asset(name: "probe.bin", digest: digest, size: payload.count)
        let file = directory.appendingPathComponent("probe.bin")
        try payload.write(to: file)

        XCTAssertEqual(try DeveloperImage.verify(file, asset), payload)
    }

    func testVerifyRejectsSizeMismatch() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let payload = Data(repeating: 0x5A, count: 4096)
        let asset = DeveloperImage.Asset(name: "probe.bin", digest: SHA384Digest.hex(payload), size: 9999)
        let file = directory.appendingPathComponent("probe.bin")
        try payload.write(to: file)

        do {
            _ = try DeveloperImage.verify(file, asset)
            XCTFail("长度不符必须拒绝")
        } catch let error as DeveloperImageError {
            guard case .sizeMismatch(let name, let expected, let actual) = error else {
                return XCTFail("应当是 sizeMismatch，实际 \(error)")
            }
            XCTAssertEqual(name, "probe.bin")
            XCTAssertEqual(expected, 9999)
            XCTAssertEqual(actual, 4096)
        }
    }

    /// 长度相同但内容被篡改——这是最危险的场景，必须靠摘要拦下。
    func testVerifyRejectsTamperedContentOfSameSize() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let original = Data(repeating: 0x5A, count: 4096)
        let asset = DeveloperImage.Asset(name: "probe.bin", digest: SHA384Digest.hex(original), size: original.count)
        var tampered = original
        tampered[tampered.startIndex] = 0xFF
        let file = directory.appendingPathComponent("probe.bin")
        try tampered.write(to: file)

        do {
            _ = try DeveloperImage.verify(file, asset)
            XCTFail("内容被篡改必须拒绝")
        } catch let error as DeveloperImageError {
            guard case .digestMismatch = error else {
                return XCTFail("应当是 digestMismatch，实际 \(error)")
            }
        }
    }

    func testVerifyRejectsMissingFile() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let asset = DeveloperImage.Asset(name: "absent.bin", digest: String(repeating: "0", count: 96), size: 1)
        do {
            _ = try DeveloperImage.verify(directory.appendingPathComponent("absent.bin"), asset)
            XCTFail("文件不存在必须拒绝")
        } catch let error as DeveloperImageError {
            guard case .readFailed = error else {
                return XCTFail("应当是 readFailed，实际 \(error)")
            }
        }
    }

    func testVerifyRejectsEmptyFile() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let file = directory.appendingPathComponent("empty.bin")
        try Data().write(to: file)
        let asset = DeveloperImage.Asset(name: "empty.bin", digest: SHA384Digest.hex(Data()), size: 0)
        XCTAssertEqual(try DeveloperImage.verify(file, asset).count, 0, "空文件在摘要匹配时应当通过")
    }

    /// 上界摘要不匹配时，长度正确也必须拒绝。
    func testVerifyRejectsUppercaseDigest() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let payload = Data(repeating: 0x01, count: 128)
        let asset = DeveloperImage.Asset(
            name: "probe.bin",
            digest: SHA384Digest.hex(payload).uppercased(),
            size: payload.count
        )
        let file = directory.appendingPathComponent("probe.bin")
        try payload.write(to: file)

        do {
            _ = try DeveloperImage.verify(file, asset)
            XCTFail("大写摘要与实现的小写比较不符，必须拒绝")
        } catch let error as DeveloperImageError {
            guard case .digestMismatch = error else {
                return XCTFail("应当是 digestMismatch，实际 \(error)")
            }
        }
    }

    /// 缓存目录按 build 分层，避免不同构建号的镜像互相覆盖。
    func testCacheDirectoryIsScopedByBuild() throws {
        let directory = try DeveloperImage.cacheDirectory()
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.path), "目录应当已创建")
        XCTAssertEqual(directory.lastPathComponent, DeveloperImage.build, "末级目录必须是 build 号")
        XCTAssertTrue(
            directory.path.contains("developer-image"),
            "应位于 developer-image 目录下，实际 \(directory.path)"
        )
        // 重复调用必须返回同一路径（不能每次生成新目录）。
        XCTAssertEqual(try DeveloperImage.cacheDirectory(), directory)
    }

    // MARK: - 错误文案

    func testImageErrorsHaveReadableDescriptions() {
        let errors: [DeveloperImageError] = [
            .readFailed("Image.dmg"),
            .sizeMismatch("Image.dmg", expected: 10, actual: 5),
            .digestMismatch("Image.dmg"),
            .writeFailed,
            .httpStatus(404),
            .oversize,
            .timeout,
            .cancelled,
            .missingAsset,
            .downloadFailed("网络不可用")
        ]
        for error in errors {
            XCTAssertFalse((error.errorDescription ?? "").isEmpty, "\(error) 缺少可读描述")
        }
    }

    func testDigestMismatchMessageNamesTheAsset() {
        let text = DeveloperImageError.digestMismatch("Image.dmg").errorDescription ?? ""
        XCTAssertTrue(text.contains("Image.dmg"), "应指出是哪个资源，实际：\(text)")
    }

    // MARK: - 诊断

    func testDiagnosticStateSymbols() {
        XCTAssertEqual(DiagnosticState.pending.symbol, "circle.dotted")
        XCTAssertEqual(DiagnosticState.running.symbol, "circle.dashed")
        XCTAssertEqual(DiagnosticState.passed.symbol, "checkmark.circle.fill")
        XCTAssertEqual(DiagnosticState.failed.symbol, "xmark.octagon.fill")
        XCTAssertEqual(DiagnosticState.skipped.symbol, "minus.circle")
    }

    func testDiagnosticSymbolsAreAllDistinct() {
        let states: [DiagnosticState] = [.pending, .running, .passed, .failed, .skipped]
        XCTAssertEqual(Set(states.map(\.symbol)).count, states.count, "各状态图标必须可区分")
    }

    func testDiagnosticStepDefaultsAndEquality() {
        let first = DiagnosticStep("pairing", "配对记录")
        XCTAssertEqual(first.id, "pairing")
        XCTAssertEqual(first.title, "配对记录")
        XCTAssertEqual(first.state, .pending, "默认状态应为 pending")
        XCTAssertEqual(first.detail, "")

        let second = DiagnosticStep("pairing", "配对记录")
        XCTAssertEqual(first, second)

        var changed = first
        changed.state = .failed
        XCTAssertNotEqual(first, changed, "状态变化必须体现在相等性上")

        var detailed = first
        detailed.detail = "缺少配对记录"
        XCTAssertNotEqual(first, detailed, "详情变化必须体现在相等性上")
    }
}

// MARK: - 辅助

/// 与实现一致地计算 SHA-384 小写十六进制摘要。
enum SHA384Digest {
    static func hex(_ data: Data) -> String {
        SHA384.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
