import Darwin
import Foundation
import Virtualization

private func hostMacOSVersionString() -> String {
    let v = ProcessInfo.processInfo.operatingSystemVersion
    return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
}

private func hostArchString() -> String {
    #if arch(arm64)
        return "arm64"
    #elseif arch(x86_64)
        return "x86_64"
    #else
        return "unknown"
    #endif
}

private func isRosettaInstalled() -> Bool {
    #if arch(arm64)
        return VZLinuxRosettaDirectoryShare.availability == .installed
    #else
        return false
    #endif
}

private func isNestedVirtualizationSupportedOnHost() -> Bool {
    if #available(macOS 15.0, *) {
        return VZGenericPlatformConfiguration.isNestedVirtualizationSupported
    }
    return false
}

private func probeRepresentativeSaveRestore(includeRosetta: Bool) -> Bool {
    guard #available(macOS 14.0, *) else {
        return false
    }
    if includeRosetta && !isRosettaInstalled() {
        return false
    }

    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("local-sandbox-vz-cap-\(getpid())-\(UUID().uuidString)")
    do {
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    } catch {
        return false
    }
    defer {
        try? FileManager.default.removeItem(at: tempDir)
    }

    let kernelURL = tempDir.appendingPathComponent("probe-kernel")
    let diskURL = tempDir.appendingPathComponent("probe-disk.img")

    guard FileManager.default.createFile(atPath: kernelURL.path, contents: Data(count: 4096)),
          FileManager.default.createFile(atPath: diskURL.path, contents: Data(count: 65536))
    else {
        return false
    }

    var netFds: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &netFds) == 0 else {
        return false
    }
    var bufSize: Int32 = 1_048_576
    _ = setsockopt(netFds[0], SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    _ = setsockopt(netFds[0], SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    _ = setsockopt(netFds[1], SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    _ = setsockopt(netFds[1], SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

    let guestNetFH = FileHandle(fileDescriptor: netFds[0], closeOnDealloc: true)
    let hostNetFH = FileHandle(fileDescriptor: netFds[1], closeOnDealloc: true)

    var consolePipeFds: [Int32] = [-1, -1]
    guard Darwin.pipe(&consolePipeFds) == 0 else {
        return false
    }
    let consoleReadFH = FileHandle(fileDescriptor: consolePipeFds[0], closeOnDealloc: true)
    let consoleWriteFH = FileHandle(fileDescriptor: consolePipeFds[1], closeOnDealloc: true)

    return withExtendedLifetime((guestNetFH, hostNetFH, consoleReadFH, consoleWriteFH)) {
        do {
            let config = VZVirtualMachineConfiguration()
            config.cpuCount = max(1, VZVirtualMachineConfiguration.minimumAllowedCPUCount)
            config.memorySize = max(512 * 1024 * 1024, VZVirtualMachineConfiguration.minimumAllowedMemorySize)

            let platform = VZGenericPlatformConfiguration()
            platform.machineIdentifier = VZGenericMachineIdentifier()
            config.platform = platform

            let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
            bootLoader.commandLine = "console=hvc0"
            config.bootLoader = bootLoader

            let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: diskURL, readOnly: false)
            config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]
            config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
            config.socketDevices = [VZVirtioSocketDeviceConfiguration()]

            let netDevice = VZVirtioNetworkDeviceConfiguration()
            netDevice.macAddress = VZMACAddress.randomLocallyAdministered()
            netDevice.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: guestNetFH)
            config.networkDevices = [netDevice]

            let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()
            serialPort.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: nil,
                fileHandleForWriting: consoleWriteFH
            )
            config.serialPorts = [serialPort]

            #if arch(arm64)
                if includeRosetta {
                    let rosetta = try VZLinuxRosettaDirectoryShare()
                    try rosetta.setCachingOptions(.abstractSocket("rosetta"))
                    let fs = VZVirtioFileSystemDeviceConfiguration(tag: "vz-rosetta")
                    fs.share = rosetta
                    config.directorySharingDevices = [fs]
                }
            #endif

            try config.validate()
            try config.validateSaveRestoreSupport()
            return true
        } catch {
            return false
        }
    }
}

func probeCapabilities() -> CapabilitiesData {
    let virtualizationSupported = VZVirtualMachine.isSupported
    let rosetta = isRosettaInstalled()
    let saveRestore = virtualizationSupported ? probeRepresentativeSaveRestore(includeRosetta: false) : false
    let saveRestoreWithRosetta =
        (virtualizationSupported && rosetta) ? probeRepresentativeSaveRestore(includeRosetta: true) : false
    return CapabilitiesData(
        protocolVersion: BuildInfo.protocolVersion,
        macosVersion: hostMacOSVersionString(),
        arch: hostArchString(),
        virtualizationSupported: virtualizationSupported,
        rosettaAvailable: rosetta,
        nestedVirtualizationSupported: isNestedVirtualizationSupportedOnHost(),
        saveRestoreSupported: saveRestore,
        saveRestoreWithRosettaSupported: saveRestoreWithRosetta
    )
}
