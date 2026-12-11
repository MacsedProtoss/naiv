#!/usr/bin/env swift
// Optional helper: install a stock macOS IPSW into raw root/aux images via Virtualization.framework.
// nai itself is image-agnostic; this script is only one optional way to produce a Layer 0 image.

import Foundation
import Virtualization

guard CommandLine.arguments.count >= 4 else {
    fputs("Usage: import-ipsw-vz.swift <ipsw-path> <out-dir> <disk-size-gib>\n", stderr)
    exit(1)
}

let ipswURL = URL(fileURLWithPath: CommandLine.arguments[1])
let outDir = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
let diskSizeGiB = UInt64(CommandLine.arguments[3]) ?? 64

try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
let rootURL = outDir.appendingPathComponent("root.raw")
let auxURL = outDir.appendingPathComponent("aux.raw")
let hwModelURL = outDir.appendingPathComponent("hardware-model.bin")
let machineIDURL = outDir.appendingPathComponent("machine-id.bin")

let sema = DispatchSemaphore(value: 0)
var loadedImage: VZMacOSRestoreImage?
var loadErr: Error?

VZMacOSRestoreImage.load(from: ipswURL) { result in
    switch result {
    case .success(let image):
        loadedImage = image
    case .failure(let error):
        loadErr = error
    }
    sema.signal()
}
sema.wait()

if let err = loadErr {
    fputs("Failed to load IPSW: \(err)\n", stderr)
    exit(1)
}

guard let image = loadedImage, let req = image.mostFeaturefulSupportedConfiguration else {
    fputs("No supported macOS VM configuration found for this host.\n", stderr)
    exit(1)
}

let fd = open(rootURL.path, O_RDWR | O_CREAT | O_TRUNC, 0o644)
guard fd >= 0 else { perror("open root.raw"); exit(1) }
guard ftruncate(fd, off_t(diskSizeGiB * 1024 * 1024 * 1024)) == 0 else { perror("ftruncate"); exit(1) }
close(fd)

let auxStorage = try VZMacAuxiliaryStorage(creatingStorageAt: auxURL, hardwareModel: req.hardwareModel, options: [.allowOverwrite])
try req.hardwareModel.dataRepresentation.write(to: hwModelURL)
let machineID = VZMacMachineIdentifier()
try machineID.dataRepresentation.write(to: machineIDURL)

let platform = VZMacPlatformConfiguration()
platform.hardwareModel = req.hardwareModel
platform.auxiliaryStorage = auxStorage
platform.machineIdentifier = machineID

let config = VZVirtualMachineConfiguration()
config.platform = platform
config.bootLoader = VZMacOSBootLoader()
config.cpuCount = max(req.minimumSupportedCPUCount, 4)
config.memorySize = max(req.minimumSupportedMemorySize, 8 * 1024 * 1024 * 1024)

let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: rootURL, readOnly: false)
config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]
try config.validate()

let queue = DispatchQueue(label: "nai.ipsw.install")
let vm = VZVirtualMachine(configuration: config, queue: queue)
let installSema = DispatchSemaphore(value: 0)
var installErr: Error?

queue.async {
    let installer = VZMacOSInstaller(virtualMachine: vm, restoringFromImageAt: ipswURL)
    let obs = installer.progress.observe(\.fractionCompleted, options: [.new]) { p, _ in
        let pct = Int(p.fractionCompleted * 100.0)
        fputs("\rInstalling macOS IPSW: \(pct)%", stderr)
    }
    installer.install { result in
        obs.invalidate()
        fputs("\n", stderr)
        if case .failure(let err) = result {
            installErr = err
        }
        installSema.signal()
    }
}
installSema.wait()

if let err = installErr {
    fputs("IPSW install failed: \(err)\n", stderr)
    exit(1)
}
print("Created \(rootURL.path) and \(auxURL.path)")
