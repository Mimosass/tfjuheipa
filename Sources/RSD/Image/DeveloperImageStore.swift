import CryptoKit
import Foundation

// MARK: - 开发者镜像（缓存与下载）

// 对应源项目 src/rsd/developerImage/{asset,cache,download}.ts。
//
// 只做「不依赖设备」的部分：固定清单 → 在线下载（真实字节进度）→ SHA-384 校验
// → 校验通过才原子改名发布。签名与上传挂载需要真实设备，尚未接入。
//
// 与源实现的差异：源项目把缓存放 App Group；侧载 App 拿不到 App Group 权限，
// 这里用 Documents/tf-relay/developer-image/<build>/。

enum DeveloperImage {
    /// 固定到已验证的清单：doronz88/DeveloperDiskImage，BuildManifest build 27A5228h。
    /// 升级时必须同时更新支持列表、长度与摘要。
    static let build = "27A5228h"
    static let revision = "e2aaeac89ca8fa56c2fa1f144d182994e07a525b"
    static let remotePath = "PersonalizedImages/Xcode_iOS_DDI_Personalized"

    struct Asset: Sendable {
        var name: String
        var digest: String
        var size: Int
    }

    /// 两种镜像共用同一套完整性校验。
    static let assets: [Asset] = [
        Asset(
            name: "Image.dmg.trustcache",
            digest: "9ca53c2c24c7fcd840300c2b58a2531f87431bb49a32c579431acd28d0473a3cb3ebc8ae45cffc5f3c516ee9eddc296a",
            size: 1895
        ),
        Asset(
            name: "Image.dmg",
            digest: "8d8e548cd9ce4f77d33dd1937c9d8890bc246d6c3c9bddbdea1a9e29c458672143e2fdd4924832801aa0858c3e44bb8b",
            size: 15_733_248
        )
    ]

    /// 支持的 board:chip 组合严格取自 Apple 清单。
    static let supportedDevices: Set<String> = [
        "12:32784", "8:32784", "14:32784", "10:32784", "8:33040", "10:33040",
        "10:32789", "2:32789", "12:32789", "4:32789", "14:32789", "6:32789",
        "10:33104", "24:33040", "26:33040", "14:32800", "10:32800", "26:32800",
        "8:33056", "10:33056", "6:32816", "2:32816", "8:33088", "10:33088",
        "16:33040", "10:33025", "12:33025", "14:33025", "8:33025", "12:33040",
        "14:33040", "12:33056", "14:33056", "16:32816", "4:33072", "6:33072",
        "12:33088", "14:33088", "12:32785", "14:32785", "36:33027", "4:33027",
        "36:32800", "28:32784", "38:32800", "30:32784", "24:32816", "26:32816",
        "4:32785", "6:32785", "20:32800", "22:32800", "28:32800", "30:32800",
        "20:33025", "22:33025", "4:33025", "6:33025", "4:33040", "6:33040",
        "12:32807", "28:32807", "14:32807", "30:32807", "8:32807", "24:32807",
        "10:32807", "26:32807", "16:33027", "18:33027", "8:33072", "10:33072",
        "60:32807", "62:32807", "56:32807", "58:32807", "10:24610", "16:33056",
        "18:33056", "16:33042", "18:33042", "8:33027", "10:33027", "12:33027",
        "14:33027", "24:33027", "26:33027", "28:33027", "30:33027", "20:33042",
        "22:33042", "8:33058", "10:33058", "8:33042", "10:33042", "12:33042",
        "14:33042", "12:33058", "14:33058", "16:33074", "18:33074", "8:33074",
        "10:33074", "24:32784", "12:33074", "14:33074", "26:32784", "20:33074",
        "22:33074", "8:33090", "10:33090", "12:33090", "14:33090", "4:32816",
        "22:32784", "12:32800", "22:33104", "12:33104", "14:33104", "8:33104",
        "4:33088", "144:65025"
    ]

    static func supports(board: Int, chip: Int) -> Bool {
        supportedDevices.contains("\(board):\(chip)")
    }

    /// 缓存目录：Documents/tf-relay/developer-image/<build>/。
    static func cacheDirectory() throws -> URL {
        let base = try FileManager.default.url(
            for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let directory = base
            .appendingPathComponent("tf-relay", isDirectory: true)
            .appendingPathComponent("developer-image", isDirectory: true)
            .appendingPathComponent(build, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    /// 按给定清单读回并校验一组文件（缺失或校验失败会重下）。
    static func readVerified(
        assets: [Asset],
        remotePath: String,
        directory: URL,
        isCancelled: () -> Bool = { false },
        report: @escaping @Sendable (PreparationProgress) -> Void = { _ in }
    ) async throws -> [String: Data] {
        let total = assets.reduce(0) { $0 + $1.size }
        var completed = 0
        var downloaded = false
        var results: [String: Data] = [:]

        cleanStalePartials(in: directory, active: [])

        for asset in assets {
            try checkCancelled(isCancelled)
            let target = directory.appendingPathComponent(asset.name)

            if FileManager.default.fileExists(atPath: target.path) {
                do {
                    results[asset.name] = try verify(target, asset)
                    completed += asset.size
                    continue
                } catch {
                    try? FileManager.default.removeItem(at: target)
                }
            }

            var lastError: Error = DeveloperImageError.downloadFailed("未知错误")
            for url in remoteURLs(for: asset, path: remotePath) {
                try checkCancelled(isCancelled)
                let partial = target.appendingPathExtension("\(UUID().uuidString).part")
                do {
                    downloaded = true
                    report(PreparationProgress(
                        stage: .downloading,
                        message: asset.name,
                        completedBytes: Int64(completed),
                        totalBytes: Int64(total)
                    ))
                    try await download(
                        url: url,
                        destination: partial,
                        expectedSize: asset.size,
                        isCancelled: isCancelled
                    ) { bytes in
                        report(PreparationProgress(
                            stage: .downloading,
                            message: asset.name,
                            completedBytes: Int64(completed + bytes),
                            totalBytes: Int64(total)
                        ))
                    }
                    let data = try verify(partial, asset)
                    try checkCancelled(isCancelled)
                    try? FileManager.default.removeItem(at: target)
                    try FileManager.default.moveItem(at: partial, to: target)
                    results[asset.name] = data
                    break
                } catch {
                    lastError = error
                    try? FileManager.default.removeItem(at: partial)
                    try checkCancelled(isCancelled)
                }
            }

            guard results[asset.name] != nil else { throw lastError }
            completed += asset.size
        }

        if downloaded { report(PreparationProgress(stage: .checking, message: "校验完成")) }
        return results
    }

    /// 读回传统镜像的两个文件。
    static func readVerifiedAssets(
        isCancelled: () -> Bool = { false },
        report: @escaping @Sendable (PreparationProgress) -> Void = { _ in }
    ) async throws -> (image: Data, trustcache: Data) {
        let directory = try cacheDirectory()
        let results = try await readVerified(
            assets: assets,
            remotePath: remotePath,
            directory: directory,
            isCancelled: isCancelled,
            report: report
        )
        guard let image = results["Image.dmg"], let trustcache = results["Image.dmg.trustcache"] else {
            throw DeveloperImageError.missingAsset
        }
        return (image, trustcache)
    }

    // MARK: 校验

    static func verify(_ file: URL, _ asset: Asset) throws -> Data {
        guard let data = try? Data(contentsOf: file) else { throw DeveloperImageError.readFailed(asset.name) }
        guard data.count == asset.size else {
            throw DeveloperImageError.sizeMismatch(asset.name, expected: asset.size, actual: data.count)
        }
        let digest = SHA384.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard digest == asset.digest else { throw DeveloperImageError.digestMismatch(asset.name) }
        return data
    }

    // MARK: 下载

    static func remoteURLs(for asset: Asset, path: String) -> [URL] {
        [
            "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/\(revision)/\(path)/\(asset.name)",
            "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@\(revision)/\(path)/\(asset.name)"
        ].compactMap(URL.init(string:))
    }

    /// 边下边写，按真实字节上报进度；超过期望长度、停滞或取消都立即终止。
    static func download(
        url: URL,
        destination: URL,
        expectedSize: Int,
        isCancelled: () -> Bool,
        progress: @escaping (Int) -> Void
    ) async throws {
        var request = URLRequest(url: url)
        request.timeoutInterval = 45
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        guard let handle = FileHandle(forWritingAtPath: destination.path) else {
            throw DeveloperImageError.writeFailed
        }
        defer { try? handle.close() }

        do {
            let (stream, response) = try await URLSession.shared.bytes(for: request)
            if let http = response as? HTTPURLResponse, http.statusCode != 200 {
                throw DeveloperImageError.httpStatus(http.statusCode)
            }
            var written = 0
            var buffer = Data()
            buffer.reserveCapacity(65_536)
            for try await byte in stream {
                buffer.append(byte)
                if buffer.count >= 65_536 {
                    try checkCancelled(isCancelled)
                    written += buffer.count
                    guard written <= expectedSize else { throw DeveloperImageError.oversize }
                    try handle.write(contentsOf: buffer)
                    progress(written)
                    buffer.removeAll(keepingCapacity: true)
                }
            }
            if !buffer.isEmpty {
                written += buffer.count
                guard written <= expectedSize else { throw DeveloperImageError.oversize }
                try handle.write(contentsOf: buffer)
                progress(written)
            }
            try handle.synchronize()
        } catch let error as URLError where error.code == .timedOut {
            throw DeveloperImageError.timeout
        }
    }

    // MARK: 辅助

    private static func checkCancelled(_ isCancelled: () -> Bool) throws {
        if isCancelled() { throw DeveloperImageError.cancelled }
    }

    private static func cleanStalePartials(in directory: URL, active: Set<String>) {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path) else { return }
        for name in names where name.hasSuffix(".part") && !active.contains(name) {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(name))
        }
    }
}

enum DeveloperImageError: LocalizedError {
    case readFailed(String)
    case sizeMismatch(String, expected: Int, actual: Int)
    case digestMismatch(String)
    case writeFailed
    case httpStatus(Int)
    case oversize
    case timeout
    case cancelled
    case missingAsset
    case downloadFailed(String)

    var errorDescription: String? {
        switch self {
        case .readFailed(let name): return "无法读取缓存文件：\(name)"
        case .sizeMismatch(let name, let expected, let actual):
            return "开发者镜像长度不符：\(name)（期望 \(expected)，实际 \(actual)）"
        case .digestMismatch(let name): return "开发者镜像校验失败：\(name)，请重试下载"
        case .writeFailed: return "开发者镜像写入失败"
        case .httpStatus(let status): return "开发者镜像下载失败（HTTP \(status)）"
        case .oversize: return "下载文件长度超限"
        case .timeout: return "下载连接超时"
        case .cancelled: return "操作已取消"
        case .missingAsset: return "开发者镜像文件不完整"
        case .downloadFailed(let message): return "无法下载开发者镜像，请检查网络后重试：\(message)"
        }
    }
}