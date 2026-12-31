import Foundation
import Virtualization

// Native signed Virtualization.framework IPSW helper for `naiv image init`.
// Replaces the unsigned prototype `scripts/import-ipsw-vz.swift`.
//
// Subcommands:
//   nai-ipsw-helper resolve <latest|ver|ver-build>
//   nai-ipsw-helper inspect <ipsw-path>
//   nai-ipsw-helper install <ipsw-path> <out-dir> <disk-gb>

struct ResolveOutput: Encodable {
    let url: String
    let os_version: String
    let os_build: String
    let sha1: String?
    let size_bytes: UInt64?
}

struct InspectOutput: Encodable {
    let os_version: String
    let os_build: String
    let min_cpus: Int
    let min_memory_bytes: UInt64
}

struct InstallMeta: Encodable {
    let root_raw: String
    let aux_raw: String
    let hardware_model: String
    let machine_id: String
    let ecid: UInt64
    let ecid_hex: String
    let os_version: String
    let os_build: String
    let virtual_size: UInt64
}

func fail(_ msg: String) -> Never {
    fputs("nai-ipsw-helper: error: \(msg)\n", stderr)
    exit(1)
}

func printJSON<T: Encodable>(_ value: T) {
    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    guard let data = try? enc.encode(value),
          let str = String(data: data, encoding: .utf8) else {
        fail("failed to encode JSON output")
    }
    print(str)
}

func emitProgress(_ pct: Int, stage: String) {
    let line = "{\"event\":\"progress\",\"stage\":\"\(stage)\",\"percent\":\(pct)}\n"
    fputs(line, stderr)
    fflush(stderr)
}

func formatOSVersion(_ v: OperatingSystemVersion) -> String {
    if v.patchVersion == 0 {
        return "\(v.majorVersion).\(v.minorVersion)"
    }
    return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
}

func extractECID(fromMachineIDData data: Data) throws -> UInt64 {
    let obj = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
    guard let dict = obj as? [String: Any] else {
        throw NSError(domain: "nai-ipsw-helper", code: 2, userInfo: [
            NSLocalizedDescriptionKey: "machine-id.bin is not a plist dictionary"
        ])
    }
    if let num = dict["ECID"] as? NSNumber {
        return num.uint64Value
    }
    if let u = dict["ECID"] as? UInt64 {
        return u
    }
    if let i = dict["ECID"] as? Int64 {
        return UInt64(bitPattern: i)
    }
    throw NSError(domain: "nai-ipsw-helper", code: 3, userInfo: [
        NSLocalizedDescriptionKey: "ECID key missing from machine-id.bin"
    ])
}

func fetchLatestViaVZ() -> ResolveOutput {
    let sema = DispatchSemaphore(value: 0)
    var resImage: VZMacOSRestoreImage?
    var resErr: Error?
    VZMacOSRestoreImage.fetchLatestSupported { result in
        switch result {
        case .success(let img): resImage = img
        case .failure(let err): resErr = err
        }
        sema.signal()
    }
    sema.wait()
    if let err = resErr {
        fail("VZMacOSRestoreImage.fetchLatestSupported failed: \(err)")
    }
    guard let img = resImage else {
        fail("VZMacOSRestoreImage.fetchLatestSupported returned nil")
    }
    return ResolveOutput(
        url: img.url.absoluteString,
        os_version: formatOSVersion(img.operatingSystemVersion),
        os_build: img.buildVersion,
        sha1: nil,
        size_bytes: nil
    )
}

func fetchCatalogEntries() -> [ResolveOutput] {
    let catalogURL = URL(string: "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml")!
    let sema = DispatchSemaphore(value: 0)
    var rawData: Data?
    var reqErr: Error?
    let task = URLSession.shared.dataTask(with: catalogURL) { data, _, err in
        rawData = data
        reqErr = err
        sema.signal()
    }
    task.resume()
    sema.wait()
    if let err = reqErr {
        fail("failed to fetch Apple macOS IPSW catalog: \(err)")
    }
    guard let data = rawData,
          let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
          let sets = root["MobileDeviceSoftwareVersionsByVersion"] as? [String: Any],
          let v1 = sets["1"] as? [String: Any],
          let devices = v1["MobileDeviceSoftwareVersions"] as? [String: Any],
          let vma = devices["VirtualMac2,1"] as? [String: Any] else {
        fail("unexpected Apple IPSW catalog plist structure")
    }
    var out: [ResolveOutput] = []
    for (buildKey, entryAny) in vma {
        guard let entry = entryAny as? [String: Any],
              let restore = entry["Restore"] as? [String: Any],
              let url = restore["FirmwareURL"] as? String else {
            continue
        }
        let ver = (restore["ProductVersion"] as? String) ?? ""
        let build = (restore["BuildVersion"] as? String) ?? buildKey
        let sha1 = restore["FirmwareSHA1"] as? String
        let sz = (restore["FirmwareSize"] as? NSNumber)?.uint64Value
        out.append(ResolveOutput(url: url, os_version: ver, os_build: build, sha1: sha1, size_bytes: sz))
    }
    return out.sorted {
        if $0.os_version != $1.os_version {
            return $0.os_version.compare($1.os_version, options: .numeric) == .orderedDescending
        }
        return $0.os_build.compare($1.os_build, options: .numeric) == .orderedDescending
    }
}

func cmdResolve(_ target: String) {
    let cleaned = target.replacingOccurrences(of: "macos:", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
    if cleaned.isEmpty || cleaned == "latest" {
        printJSON(fetchLatestViaVZ())
        return
    }
    if cleaned == "--catalog" || cleaned == "catalog" {
        printJSON(fetchCatalogEntries())
        return
    }
    let entries = fetchCatalogEntries()
    // Exact `<ver>-<build>` match (e.g. `26.5-25F71`)
    if cleaned.contains("-") {
        let parts = cleaned.split(separator: "-", maxSplits: 1)
        let wantVer = String(parts[0])
        let wantBuild = String(parts[1])
        if let hit = entries.first(where: { $0.os_build.caseInsensitiveCompare(wantBuild) == .orderedSame && (wantVer.isEmpty || $0.os_version == wantVer) }) {
            printJSON(hit)
            return
        }
    }
    // Exact version or build match (e.g. `26.5` or `25F71`)
    if let hit = entries.first(where: { $0.os_version == cleaned || $0.os_build.caseInsensitiveCompare(cleaned) == .orderedSame }) {
        printJSON(hit)
        return
    }
    // Prefix match (e.g. `26.5` matching `26.5.1`)
    if let hit = entries.first(where: { $0.os_version.hasPrefix(cleaned + ".") }) {
        printJSON(hit)
        return
    }
    // Fallback: check VZ latest in case it's a beta/new build not yet in mesu catalog
    let latest = fetchLatestViaVZ()
    if latest.os_version == cleaned || latest.os_build.caseInsensitiveCompare(cleaned) == .orderedSame || "\(latest.os_version)-\(latest.os_build)".caseInsensitiveCompare(cleaned) == .orderedSame {
        printJSON(latest)
        return
    }
    let avail = entries.prefix(8).map { "\($0.os_version)-\($0.os_build)" }.joined(separator: ", ")
    fail("no Apple IPSW found matching '\(cleaned)' (latest via VZ: \(latest.os_version)-\(latest.os_build); catalog sample: \(avail))")
}

func loadLocalIPSW(_ ipswPath: String) -> VZMacOSRestoreImage {
    let url = URL(fileURLWithPath: ipswPath)
    guard FileManager.default.fileExists(atPath: url.path) else {
        fail("IPSW file not found: \(ipswPath)")
    }
    let sema = DispatchSemaphore(value: 0)
    var loaded: VZMacOSRestoreImage?
    var loadErr: Error?
    VZMacOSRestoreImage.load(from: url) { result in
        switch result {
        case .success(let img): loaded = img
        case .failure(let err): loadErr = err
        }
        sema.signal()
    }
    sema.wait()
    if let err = loadErr {
        fail("failed to load IPSW '\(ipswPath)': \(err)")
    }
    guard let img = loaded else {
        fail("VZMacOSRestoreImage.load returned nil for '\(ipswPath)'")
    }
    return img
}

func cmdInspect(_ ipswPath: String) {
    let img = loadLocalIPSW(ipswPath)
    let req = img.mostFeaturefulSupportedConfiguration
    let out = InspectOutput(
        os_version: formatOSVersion(img.operatingSystemVersion),
        os_build: img.buildVersion,
        min_cpus: req?.minimumSupportedCPUCount ?? 4,
        min_memory_bytes: req?.minimumSupportedMemorySize ?? (4 * 1024 * 1024 * 1024)
    )
    printJSON(out)
}

func cmdInstall(_ ipswPath: String, outDirPath: String, diskGiB: UInt64) {
    let ipswURL = URL(fileURLWithPath: ipswPath)
    let outDir = URL(fileURLWithPath: outDirPath, isDirectory: true)
    do {
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    } catch {
        fail("create output directory '\(outDirPath)': \(error)")
    }

    let img = loadLocalIPSW(ipswPath)
    guard let req = img.mostFeaturefulSupportedConfiguration else {
        fail("this host does not support installing macOS \(formatOSVersion(img.operatingSystemVersion)) (\(img.buildVersion))")
    }

    let rootURL = outDir.appendingPathComponent("root.raw")
    let vzAuxURL = outDir.appendingPathComponent("vz-aux.img")
    let auxURL = outDir.appendingPathComponent("aux.raw")
    let hwModelURL = outDir.appendingPathComponent("hardware-model.bin")
    let machineIDURL = outDir.appendingPathComponent("machine-id.bin")
    let metaURL = outDir.appendingPathComponent("install-meta.json")

    let diskBytes = diskGiB * 1024 * 1024 * 1024
    let fd = open(rootURL.path, O_RDWR | O_CREAT | O_TRUNC, 0o644)
    guard fd >= 0 else {
        fail("open \(rootURL.path): \(String(cString: strerror(errno)))")
    }
    guard ftruncate(fd, off_t(diskBytes)) == 0 else {
        close(fd)
        fail("ftruncate \(rootURL.path) to \(diskGiB) GiB: \(String(cString: strerror(errno)))")
    }
    close(fd)

    let auxStorage: VZMacAuxiliaryStorage
    let machineID = VZMacMachineIdentifier()
    let ecid: UInt64
    do {
        auxStorage = try VZMacAuxiliaryStorage(
            creatingStorageAt: vzAuxURL,
            hardwareModel: req.hardwareModel,
            options: [.allowOverwrite]
        )
        try req.hardwareModel.dataRepresentation.write(to: hwModelURL)
        try machineID.dataRepresentation.write(to: machineIDURL)
        ecid = try extractECID(fromMachineIDData: machineID.dataRepresentation)
    } catch {
        fail("initialize VZ platform files: \(error)")
    }

    let platform = VZMacPlatformConfiguration()
    platform.hardwareModel = req.hardwareModel
    platform.auxiliaryStorage = auxStorage
    platform.machineIdentifier = machineID

    let config = VZVirtualMachineConfiguration()
    config.platform = platform
    config.bootLoader = VZMacOSBootLoader()
    config.cpuCount = max(req.minimumSupportedCPUCount, min(ProcessInfo.processInfo.activeProcessorCount, 8))
    config.memorySize = max(req.minimumSupportedMemorySize, 8 * 1024 * 1024 * 1024)

    do {
        let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: rootURL, readOnly: false)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]
        try config.validate()
    } catch {
        fail("validate VZVirtualMachineConfiguration: \(error)")
    }

    let queue = DispatchQueue(label: "nai.ipsw.install")
    let vm = VZVirtualMachine(configuration: config, queue: queue)
    let installSema = DispatchSemaphore(value: 0)
    var installErr: Error?
    var lastPct = -1

    emitProgress(0, stage: "install")
    queue.async {
        let installer = VZMacOSInstaller(virtualMachine: vm, restoringFromImageAt: ipswURL)
        let obs = installer.progress.observe(\.fractionCompleted, options: [.new]) { p, _ in
            let pct = max(0, min(100, Int((p.fractionCompleted * 100.0).rounded())))
            if pct != lastPct {
                lastPct = pct
                emitProgress(pct, stage: "install")
            }
        }
        installer.install { result in
            obs.invalidate()
            if case .failure(let err) = result {
                installErr = err
            }
            installSema.signal()
        }
    }
    installSema.wait()

    if let err = installErr {
        fail("VZMacOSInstaller failed: \(err)")
    }
    emitProgress(100, stage: "install")

    // Unwrap VZMacAuxiliaryStorage (16 KiB header + 32 MiB raw `HUFA` NVRAM disk + trailer)
    // into the exact 32 MiB raw `aux.raw` expected by Ambrosia / vmapple.
    do {
        let vzData = try Data(contentsOf: vzAuxURL)
        let rawSize = 32 * 1024 * 1024
        let headerOff = 16384
        if vzData.count >= headerOff + rawSize && vzData.subdata(in: headerOff..<(headerOff + 4)) == Data("HUFA".utf8) {
            try vzData.subdata(in: headerOff..<(headerOff + rawSize)).write(to: auxURL)
        } else if vzData.count == rawSize && vzData.prefix(4) == Data("HUFA".utf8) {
            try vzData.write(to: auxURL)
        } else {
            fail("unexpected VZMacAuxiliaryStorage format (len=\(vzData.count))")
        }
        try? FileManager.default.removeItem(at: vzAuxURL)
    } catch {
        fail("unwrap VZMacAuxiliaryStorage -> aux.raw: \(error)")
    }

    let meta = InstallMeta(
        root_raw: rootURL.path,
        aux_raw: auxURL.path,
        hardware_model: hwModelURL.path,
        machine_id: machineIDURL.path,
        ecid: ecid,
        ecid_hex: String(format: "0x%016llx", ecid),
        os_version: formatOSVersion(img.operatingSystemVersion),
        os_build: img.buildVersion,
        virtual_size: diskBytes
    )
    do {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let metaData = try enc.encode(meta)
        try metaData.write(to: metaURL)
    } catch {
        fail("write install-meta.json: \(error)")
    }
    printJSON(meta)
}

// Entry point
let args = Array(CommandLine.arguments.dropFirst())
guard let sub = args.first else {
    fail("usage: nai-ipsw-helper <resolve|inspect|install> ...")
}

switch sub {
case "resolve":
    cmdResolve(args.count >= 2 ? args[1] : "latest")
case "inspect":
    guard args.count >= 2 else { fail("usage: nai-ipsw-helper inspect <ipsw-path>") }
    cmdInspect(args[1])
case "install":
    guard args.count >= 3 else { fail("usage: nai-ipsw-helper install <ipsw-path> <out-dir> [disk-gb]") }
    let gb = args.count >= 4 ? (UInt64(args[3]) ?? 64) : 64
    cmdInstall(args[1], outDirPath: args[2], diskGiB: max(gb, 32))
default:
    fail("unknown subcommand '\(sub)' (expected resolve, inspect, or install)")
}
