import Darwin
import Foundation
import Virtualization

private struct BuiltVMConfiguration {
    let configuration: VZVirtualMachineConfiguration
    let machineIdB64: String
    let macAddress: String?
    let rosettaAttached: Bool
    let saveRestoreSupported: Bool
    let hasHostShares: Bool
    let retainedHandles: [FileHandle]
    let consoleLog: BoundedConsoleLog?
}

final class VMManager: NSObject, VZVirtualMachineDelegate, @unchecked Sendable {
    private let writer: ProtocolWriter
    private let vmQueue = DispatchQueue(label: "guest-sandbox-vz.vm")
    private let eventOutputQueue = DispatchQueue(label: "guest-sandbox-vz.events")
    private let opLock = NSLock()

    private var vm: VZVirtualMachine?
    private var vsockBridge: VsockBridge?
    private var retainedHandles: [FileHandle] = []
    private var consoleLog: BoundedConsoleLog?
    private var diskPath: String?
    private var hasHostShares = false
    private var saveRestoreSupported = false
    private var isShuttingDown = false
    private var isHostInitiatedStop = false
    private var vmStopped = false
    private var stopWaitSemaphore: DispatchSemaphore?

    init(writer: ProtocolWriter) {
        self.writer = writer
        super.init()
    }

    // MARK: - Configuration Builder

    private func requireRegularFile(at path: String, field: String) throws -> URL {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else {
            throw RunnerError(.ioError, "\(field) does not exist: '\(path)'")
        }
        guard !isDir.boolValue else {
            throw RunnerError(.invalidRequest, "\(field) must be a file, not a directory: '\(path)'")
        }
        return URL(fileURLWithPath: path)
    }

    private func requireNonSymlinkDirectory(at path: String, field: String) throws -> URL {
        // Open with O_NOFOLLOW | O_DIRECTORY and verify the resolved path matches
        // the exact expected canonical path so a concurrent symlink swap cannot
        // redirect a VirtioFS share to an unshared host directory.
        let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if fd < 0 {
            let code = errno
            throw RunnerError(
                .invalidRequest,
                "\(field) must be an existing non-symlink directory: '\(path)' (errno=\(code))"
            )
        }
        defer { Darwin.close(fd) }
        var resolvedBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        if fcntl(fd, F_GETPATH, &resolvedBuf) != 0 {
            throw RunnerError(
                .ioError,
                "failed to verify canonical path for \(field): '\(path)'"
            )
        }
        let resolvedPath = String(cString: resolvedBuf)
        // Do not use URL.standardizedFileURL here: on macOS it strips the `/private`
        // prefix from existing paths under `/private/var`, `/private/tmp`, and
        // `/private/etc`, causing legitimate canonical paths to disagree with F_GETPATH.
        var expectedPath = path
        while expectedPath.count > 1 && expectedPath.hasSuffix("/") {
            expectedPath.removeLast()
        }
        guard resolvedPath == expectedPath else {
            throw RunnerError(
                .invalidRequest,
                "\(field) resolved to '\(resolvedPath)' instead of expected '\(expectedPath)' (refusing symlink redirection)"
            )
        }
        return URL(fileURLWithPath: resolvedPath, isDirectory: true)
    }

    private func requireDirectory(at path: String, field: String) throws -> URL {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else {
            throw RunnerError(.ioError, "\(field) does not exist: '\(path)'")
        }
        guard isDir.boolValue else {
            throw RunnerError(.invalidRequest, "\(field) must be a directory: '\(path)'")
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    private func canonicalDestinationPath(
        for path: String,
        field: String
    ) throws -> (resolvedParent: URL, fileName: String, canonicalPath: String) {
        guard !path.hasSuffix("/") else {
            throw RunnerError(.invalidRequest, "\(field) must specify a file path, not a directory: '\(path)'")
        }
        let rawURL = URL(fileURLWithPath: path).standardizedFileURL
        let fileName = rawURL.lastPathComponent
        guard !fileName.isEmpty && fileName != "." && fileName != ".." && fileName != "/" else {
            throw RunnerError(.invalidRequest, "\(field) must specify a valid file name: '\(path)'")
        }
        let parentDir = rawURL.deletingLastPathComponent()
        _ = try requireDirectory(at: parentDir.path, field: "\(field) parent directory")
        let resolvedParent = parentDir.resolvingSymlinksInPath().standardizedFileURL
        let canonicalPath = resolvedParent.appendingPathComponent(fileName).path
        return (resolvedParent, fileName, canonicalPath)
    }

    private func buildConfiguration(from req: VMConfigRequest) throws -> BuiltVMConfiguration {
        let kernelURL = try requireRegularFile(at: req.kernel, field: "kernel")
        let initrdURL: URL?
        if let initrdPath = req.initrd {
            initrdURL = try requireRegularFile(at: initrdPath, field: "initrd")
        } else {
            initrdURL = nil
        }
        let diskURL = try requireRegularFile(at: req.disk, field: "disk")

        let minCPUs = VZVirtualMachineConfiguration.minimumAllowedCPUCount
        let maxCPUs = VZVirtualMachineConfiguration.maximumAllowedCPUCount
        guard req.vcpus >= minCPUs && req.vcpus <= maxCPUs else {
            throw RunnerError(
                .invalidRequest,
                "vcpus \(req.vcpus) is outside allowed range \(minCPUs)...\(maxCPUs)"
            )
        }

        let (memBytes, overflow) = req.memoryMib.multipliedReportingOverflow(by: 1024 * 1024)
        let minMem = VZVirtualMachineConfiguration.minimumAllowedMemorySize
        let maxMem = VZVirtualMachineConfiguration.maximumAllowedMemorySize
        guard !overflow && memBytes >= minMem && memBytes <= maxMem else {
            throw RunnerError(
                .invalidRequest,
                "memory_mib \(req.memoryMib) is outside allowed range \(minMem / (1024 * 1024))...\(maxMem / (1024 * 1024)) MiB"
            )
        }

        let machineId: VZGenericMachineIdentifier
        if let b64 = req.machineIdB64 {
            guard let data = Data(base64Encoded: b64) else {
                throw RunnerError(.invalidRequest, "machine_id_b64 is not valid base64")
            }
            guard let parsed = VZGenericMachineIdentifier(dataRepresentation: data) else {
                throw RunnerError(.invalidRequest, "machine_id_b64 is not a valid VZGenericMachineIdentifier")
            }
            machineId = parsed
        } else {
            machineId = VZGenericMachineIdentifier()
        }

        var handles: [FileHandle] = []

        let config = VZVirtualMachineConfiguration()
        config.cpuCount = req.vcpus
        config.memorySize = memBytes

        let platform = VZGenericPlatformConfiguration()
        platform.machineIdentifier = machineId
        config.platform = platform

        let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
        if let initrdURL = initrdURL {
            bootLoader.initialRamdiskURL = initrdURL
        }
        if let cmdline = req.cmdline {
            bootLoader.commandLine = cmdline
        }
        config.bootLoader = bootLoader

        do {
            let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: diskURL, readOnly: false)
            config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]
        } catch {
            throw RunnerError(.ioError, "failed to attach disk '\(req.disk)': \(formatError(error))")
        }

        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]

        // Network: attach only when net_fd is provided (zero NICs in air-gapped mode).
        var resolvedMac: String? = nil
        if let netFd = req.netFd {
            guard netFd >= 3 else {
                throw RunnerError(.invalidRequest, "net_fd must be >= 3")
            }
            guard fcntl(netFd, F_GETFD) >= 0 else {
                throw RunnerError(.ioError, "net_fd \(netFd) is not an open file descriptor: \(formatErrno(errno))")
            }
            var sockType: Int32 = 0
            var sockTypeLen = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(netFd, SOL_SOCKET, SO_TYPE, &sockType, &sockTypeLen) == 0 else {
                throw RunnerError(.ioError, "net_fd \(netFd) is not a socket: \(formatErrno(errno))")
            }
            guard sockType == SOCK_DGRAM else {
                throw RunnerError(.invalidRequest, "net_fd \(netFd) must be a SOCK_DGRAM socket")
            }

            var bufSize: Int32 = 1_048_576
            if setsockopt(netFd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size)) != 0 {
                logDiagnostic("warning: setsockopt(SO_SNDBUF, 1 MiB) on net_fd \(netFd) failed: \(formatErrno(errno))")
            }
            if setsockopt(netFd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size)) != 0 {
                logDiagnostic("warning: setsockopt(SO_RCVBUF, 1 MiB) on net_fd \(netFd) failed: \(formatErrno(errno))")
            }

            let vzMac: VZMACAddress
            if let macStr = req.mac {
                guard let parsedMac = VZMACAddress(string: macStr) else {
                    throw RunnerError(.invalidRequest, "invalid MAC address '\(macStr)'")
                }
                vzMac = parsedMac
            } else {
                vzMac = VZMACAddress.randomLocallyAdministered()
            }

            let dupFd = Darwin.dup(netFd)
            guard dupFd >= 0 else {
                throw RunnerError(.ioError, "dup(net_fd \(netFd)) failed: \(formatErrno(errno))")
            }
            let dupFlags = fcntl(dupFd, F_GETFD)
            if dupFlags >= 0 {
                _ = fcntl(dupFd, F_SETFD, dupFlags | FD_CLOEXEC)
            }
            let netFH = FileHandle(fileDescriptor: dupFd, closeOnDealloc: true)
            handles.append(netFH)

            let netDevice = VZVirtioNetworkDeviceConfiguration()
            netDevice.macAddress = vzMac
            netDevice.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: netFH)
            config.networkDevices = [netDevice]
            resolvedMac = vzMac.string
        } else {
            config.networkDevices = []
        }

        // Console serial port (pipe-backed bounded log sink capped at 4 MiB; non-blocking and
        // passes validateSaveRestoreSupport on macOS 26).
        var consoleLogSink: BoundedConsoleLog? = nil
        if let consoleLogPath = req.consoleLog {
            let sink = try BoundedConsoleLog(path: consoleLogPath)
            consoleLogSink = sink

            let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()
            serialPort.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: nil,
                fileHandleForWriting: sink.guestWriteHandle
            )
            config.serialPorts = [serialPort]
        }

        // Directory sharing: optional Rosetta + explicit host shares.
        var dirDevices: [VZDirectorySharingDeviceConfiguration] = []
        var usedTags: Set<String> = []
        var rosettaAttached = false

        #if arch(arm64)
            if req.rosetta && VZLinuxRosettaDirectoryShare.availability == .installed {
                do {
                    let rosettaShare = try VZLinuxRosettaDirectoryShare()
                    if #available(macOS 14.0, *) {
                        try rosettaShare.setCachingOptions(.abstractSocket("rosetta"))
                    }
                    let fsConfig = VZVirtioFileSystemDeviceConfiguration(tag: "vz-rosetta")
                    fsConfig.share = rosettaShare
                    dirDevices.append(fsConfig)
                    usedTags.insert("vz-rosetta")
                    rosettaAttached = true
                } catch {
                    throw RunnerError(.vzError, "failed to configure Rosetta share: \(formatError(error))")
                }
            }
        #endif

        for share in req.shares {
            if usedTags.contains(share.tag) {
                throw RunnerError(.invalidRequest, "duplicate directory share tag '\(share.tag)'")
            }
            do {
                try VZVirtioFileSystemDeviceConfiguration.validateTag(share.tag)
            } catch {
                throw RunnerError(
                    .invalidRequest,
                    "invalid directory share tag '\(share.tag)': \(formatError(error))"
                )
            }
            let hostURL = try requireNonSymlinkDirectory(at: share.hostPath, field: "shares[\(share.tag)].host_path")
            let sharedDir = VZSharedDirectory(url: hostURL, readOnly: share.readOnly)
            let fsConfig = VZVirtioFileSystemDeviceConfiguration(tag: share.tag)
            fsConfig.share = VZSingleDirectoryShare(directory: sharedDir)
            dirDevices.append(fsConfig)
            usedTags.insert(share.tag)
        }

        config.directorySharingDevices = dirDevices

        do {
            try config.validate()
        } catch {
            throw RunnerError(.vzError, "VM configuration validation failed: \(formatError(error))")
        }

        let canSaveRestore: Bool
        if #available(macOS 14.0, *) {
            canSaveRestore = (try? config.validateSaveRestoreSupport()) != nil
        } else {
            canSaveRestore = false
        }

        return BuiltVMConfiguration(
            configuration: config,
            machineIdB64: machineId.dataRepresentation.base64EncodedString(),
            macAddress: resolvedMac,
            rosettaAttached: rosettaAttached,
            saveRestoreSupported: canSaveRestore,
            hasHostShares: !req.shares.isEmpty,
            retainedHandles: handles,
            consoleLog: consoleLogSink
        )
    }

    // MARK: - Operations

    func start(_ req: VMConfigRequest) throws -> StartData {
        opLock.lock()
        defer { opLock.unlock() }

        var alreadyActive = false
        var shuttingDown = false
        vmQueue.sync {
            shuttingDown = self.isShuttingDown
            alreadyActive = (self.vm != nil || self.vsockBridge != nil)
        }
        guard !shuttingDown else {
            throw RunnerError(.vzError, "runner is shutting down")
        }
        guard !alreadyActive else {
            throw RunnerError(.alreadyStarted, "a VM has already been started by this runner")
        }

        if let socketPath = req.vsockSocket {
            try VsockBridge.validateSocketPathAvailable(socketPath)
        }
        guard VZVirtualMachine.isSupported else {
            throw RunnerError(.unsupported, "Virtualization.framework is not supported on this host")
        }

        let built = try buildConfiguration(from: req)

        var bridge: VsockBridge? = nil
        if let socketPath = req.vsockSocket {
            bridge = try VsockBridge(socketPath: socketPath, vmQueue: vmQueue)
        }

        var createdVM: VZVirtualMachine?
        vmQueue.sync {
            if self.isShuttingDown {
                shuttingDown = true
                return
            }
            let v = VZVirtualMachine(configuration: built.configuration, queue: self.vmQueue)
            v.delegate = self
            self.vm = v
            self.vsockBridge = bridge
            self.retainedHandles = built.retainedHandles
            self.consoleLog = built.consoleLog
            self.diskPath = req.disk
            self.hasHostShares = built.hasHostShares
            self.saveRestoreSupported = built.saveRestoreSupported
            self.isHostInitiatedStop = false
            self.vmStopped = false
            createdVM = v
        }

        if shuttingDown || createdVM == nil {
            bridge?.stop()
            built.consoleLog?.closeAndFlush()
            throw RunnerError(.vzError, "runner is shutting down")
        }
        let newVM = createdVM!

        let startErr = runOnVMQueue { done in
            if self.isShuttingDown {
                done(RunnerError(.vzError, "runner is shutting down"))
                return
            }
            newVM.start { result in
                switch result {
                case .success:
                    done(nil)
                case .failure(let err):
                    done(err)
                }
            }
        }

        if let err = startErr {
            var bridgeToStop: VsockBridge?
            var consoleToClose: BoundedConsoleLog?
            vmQueue.sync {
                if self.vm === newVM {
                    bridgeToStop = self.vsockBridge
                    self.vsockBridge = nil
                    consoleToClose = self.consoleLog
                    self.consoleLog = nil
                    self.vm = nil
                    self.retainedHandles.removeAll()
                    self.diskPath = nil
                    self.hasHostShares = false
                    self.saveRestoreSupported = false
                }
            }
            (bridgeToStop ?? bridge)?.stop()
            (consoleToClose ?? built.consoleLog)?.closeAndFlush()
            throw RunnerError(.vzError, "vm.start() failed: \(formatError(err))")
        }

        var canAccept = false
        vmQueue.sync {
            canAccept = !self.isShuttingDown && !self.vmStopped && self.vm === newVM
        }
        if !canAccept {
            stopVMInternal(targetVM: newVM, gracefulTimeoutMs: 0)
            throw RunnerError(.vzError, "runner is shutting down")
        }

        bridge?.startAccepting(vm: newVM)

        return StartData(
            pid: getpid(),
            machineIdB64: built.machineIdB64,
            mac: built.macAddress,
            rosettaAttached: built.rosettaAttached,
            saveRestoreSupported: built.saveRestoreSupported
        )
    }

    func pauseAndSave(_ req: PauseAndSaveRequest) throws -> PauseAndSaveData {
        opLock.lock()
        defer { opLock.unlock() }

        guard #available(macOS 14.0, *) else {
            throw RunnerError(.unsupported, "VM state save/restore requires macOS 14.0 or newer")
        }

        var activeVM: VZVirtualMachine?
        var vmState: VZVirtualMachine.State = .stopped
        var sharesPresent = false
        var canSave = false
        var stoppedFlag = false
        var currentDiskPath: String?

        vmQueue.sync {
            activeVM = self.vm
            if let v = activeVM {
                vmState = v.state
            }
            sharesPresent = self.hasHostShares
            canSave = self.saveRestoreSupported
            stoppedFlag = self.vmStopped
            currentDiskPath = self.diskPath
        }

        guard let targetVM = activeVM, !stoppedFlag, (vmState == .running || vmState == .paused) else {
            throw RunnerError(.notRunning, "no running or paused VM to save")
        }

        // RFC 0011 invariant 1: fail closed if ANY host directory shares are attached.
        if sharesPresent {
            throw RunnerError(
                .unsupported,
                "pause_and_save is unsupported while host directory shares are attached"
            )
        }

        // RFC 0011 invariant 2: fail closed without pausing VM or modifying files if save/restore is unsupported.
        if !canSave {
            throw RunnerError(
                .unsupported,
                "VM configuration does not support save/restore on this host"
            )
        }

        let canonicalActiveDisk: String? = currentDiskPath.map {
            URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path
        }

        let stateDest = try canonicalDestinationPath(for: req.statePath, field: "state_path")
        if let activeDisk = canonicalActiveDisk, stateDest.canonicalPath == activeDisk {
            throw RunnerError(.invalidRequest, "state_path must not collide with active VM disk")
        }

        var snapDest: (resolvedParent: URL, fileName: String, canonicalPath: String)? = nil
        if let snapPath = req.snapshotDiskPath {
            let resolvedSnap = try canonicalDestinationPath(for: snapPath, field: "snapshot_disk_path")
            guard let activeDisk = canonicalActiveDisk else {
                throw RunnerError(.ioError, "active VM disk path is unavailable")
            }
            if resolvedSnap.canonicalPath == stateDest.canonicalPath {
                throw RunnerError(.invalidRequest, "state_path and snapshot_disk_path must be distinct paths")
            }
            if resolvedSnap.canonicalPath == activeDisk {
                throw RunnerError(.invalidRequest, "snapshot_disk_path must not collide with active VM disk")
            }
            snapDest = resolvedSnap
        }

        // Refuse to overwrite existing checkpoints BEFORE pausing the VM.
        var existingStat = stat()
        if lstat(stateDest.canonicalPath, &existingStat) == 0 {
            throw RunnerError(.ioError, "state_path already exists: '\(req.statePath)'")
        }
        if let resolvedSnap = snapDest, lstat(resolvedSnap.canonicalPath, &existingStat) == 0 {
            throw RunnerError(
                .ioError,
                "snapshot_disk_path already exists: '\(req.snapshotDiskPath ?? resolvedSnap.canonicalPath)'"
            )
        }

        // Pause VM if currently running.
        if vmState == .running {
            let pauseErr = runOnVMQueue { done in
                targetVM.pause { result in
                    switch result {
                    case .success:
                        done(nil)
                    case .failure(let err):
                        done(err)
                    }
                }
            }
            if let err = pauseErr {
                throw RunnerError(.vzError, "vm.pause() failed: \(formatError(err))")
            }
        }

        // Save state to temp file in same parent directory, then publish atomically without clobbering.
        let tempStateURL = stateDest.resolvedParent.appendingPathComponent(
            ".\(stateDest.fileName).tmp-\(getpid())-\(UUID().uuidString)"
        )
        var tempStateCreated = false
        var tempDiskURL: URL? = nil

        defer {
            if tempStateCreated {
                _ = unlink(tempStateURL.path)
            }
            if let td = tempDiskURL {
                _ = unlink(td.path)
            }
        }

        let saveErr = runOnVMQueue { done in
            targetVM.saveMachineStateTo(url: tempStateURL) { err in
                done(err)
            }
        }
        if let err = saveErr {
            _ = unlink(tempStateURL.path)
            throw RunnerError(.vzError, "vm.saveMachineStateTo() failed: \(formatError(err))")
        }
        tempStateCreated = true

        // Restrict permissions on VM state file (contains guest RAM).
        if chmod(tempStateURL.path, 0o600) != 0 {
            throw RunnerError(
                .ioError,
                "chmod(0600) on temporary state file failed: \(formatErrno(errno))"
            )
        }

        // While VM is STILL PAUSED, atomically clone disk snapshot if requested.
        if let resolvedSnap = snapDest, let srcDiskPath = currentDiskPath {
            let candidateTempDisk = resolvedSnap.resolvedParent.appendingPathComponent(
                ".\(resolvedSnap.fileName).tmp-\(getpid())-\(UUID().uuidString)"
            )
            if clonefile(srcDiskPath, candidateTempDisk.path, 0) != 0 {
                throw RunnerError(
                    .ioError,
                    "clonefile('\(srcDiskPath)' -> '\(candidateTempDisk.path)') failed: \(formatErrno(errno))"
                )
            }
            tempDiskURL = candidateTempDisk

            // Restrict snapshot disk to owner-read-only (0400) matching .vzstate's private boundary.
            if chmod(candidateTempDisk.path, 0o400) != 0 {
                throw RunnerError(
                    .ioError,
                    "chmod(0400) on snapshot disk failed: \(formatErrno(errno))"
                )
            }
        }

        // Atomically publish via link() + unlink() so existing checkpoints are never overwritten.
        if Darwin.link(tempStateURL.path, stateDest.canonicalPath) != 0 {
            throw RunnerError(
                .ioError,
                "link('\(tempStateURL.path)' -> '\(stateDest.canonicalPath)') failed: \(formatErrno(errno))"
            )
        }
        _ = unlink(tempStateURL.path)
        tempStateCreated = false

        if let resolvedSnap = snapDest, let candidateTempDisk = tempDiskURL {
            if Darwin.link(candidateTempDisk.path, resolvedSnap.canonicalPath) != 0 {
                let err = errno
                // Best-effort rollback of state_path so no half-published checkpoint remains.
                _ = unlink(stateDest.canonicalPath)
                throw RunnerError(
                    .ioError,
                    "link('\(candidateTempDisk.path)' -> '\(resolvedSnap.canonicalPath)') failed: \(formatErrno(err))"
                )
            }
            _ = unlink(candidateTempDisk.path)
            tempDiskURL = nil
        }

        return PauseAndSaveData(
            statePath: req.statePath,
            snapshotDiskPath: req.snapshotDiskPath
        )
    }

    func resume() throws {
        opLock.lock()
        defer { opLock.unlock() }

        var activeVM: VZVirtualMachine?
        var vmState: VZVirtualMachine.State = .stopped
        var stoppedFlag = false

        vmQueue.sync {
            activeVM = self.vm
            if let v = activeVM {
                vmState = v.state
            }
            stoppedFlag = self.vmStopped
        }

        guard let targetVM = activeVM, !stoppedFlag else {
            throw RunnerError(.notRunning, "no VM is active")
        }
        guard vmState == .paused else {
            throw RunnerError(.notRunning, "VM is not paused (state=\(vmState.rawValue))")
        }

        let resumeErr = runOnVMQueue { done in
            targetVM.resume { result in
                switch result {
                case .success:
                    done(nil)
                case .failure(let err):
                    done(err)
                }
            }
        }
        if let err = resumeErr {
            throw RunnerError(.vzError, "vm.resume() failed: \(formatError(err))")
        }
    }

    func restoreAndResume(_ req: RestoreAndResumeRequest) throws -> RestoreAndResumeData {
        opLock.lock()
        defer { opLock.unlock() }

        guard #available(macOS 14.0, *) else {
            throw RunnerError(.unsupported, "VM state save/restore requires macOS 14.0 or newer")
        }

        var alreadyActive = false
        var shuttingDown = false
        vmQueue.sync {
            shuttingDown = self.isShuttingDown
            alreadyActive = (self.vm != nil || self.vsockBridge != nil)
        }
        guard !shuttingDown else {
            throw RunnerError(.vzError, "runner is shutting down")
        }
        guard !alreadyActive else {
            throw RunnerError(.alreadyStarted, "a VM has already been started by this runner")
        }

        if let socketPath = req.vmConfig.vsockSocket {
            try VsockBridge.validateSocketPathAvailable(socketPath)
        }
        guard VZVirtualMachine.isSupported else {
            throw RunnerError(.unsupported, "Virtualization.framework is not supported on this host")
        }

        let stateURL = try requireRegularFile(at: req.statePath, field: "state_path")
        let built = try buildConfiguration(from: req.vmConfig)

        // Fail closed before touching state_path, disk, or vsock if save/restore is unsupported.
        guard built.saveRestoreSupported else {
            throw RunnerError(
                .unsupported,
                "VM configuration does not support save/restore on this host"
            )
        }

        var bridge: VsockBridge? = nil
        if let socketPath = req.vmConfig.vsockSocket {
            bridge = try VsockBridge(socketPath: socketPath, vmQueue: vmQueue)
        }

        var createdVM: VZVirtualMachine?
        vmQueue.sync {
            if self.isShuttingDown {
                shuttingDown = true
                return
            }
            let v = VZVirtualMachine(configuration: built.configuration, queue: self.vmQueue)
            v.delegate = self
            self.vm = v
            self.vsockBridge = bridge
            self.retainedHandles = built.retainedHandles
            self.consoleLog = built.consoleLog
            self.diskPath = req.vmConfig.disk
            self.hasHostShares = built.hasHostShares
            self.saveRestoreSupported = built.saveRestoreSupported
            self.isHostInitiatedStop = false
            self.vmStopped = false
            createdVM = v
        }

        if shuttingDown || createdVM == nil {
            bridge?.stop()
            built.consoleLog?.closeAndFlush()
            throw RunnerError(.vzError, "runner is shutting down")
        }
        let restoredVM = createdVM!

        let restoreErr = runOnVMQueue { done in
            if self.isShuttingDown {
                done(RunnerError(.vzError, "runner is shutting down"))
                return
            }
            restoredVM.restoreMachineStateFrom(url: stateURL) { err in
                done(err)
            }
        }
        if let err = restoreErr {
            var bridgeToStop: VsockBridge?
            var consoleToClose: BoundedConsoleLog?
            vmQueue.sync {
                if self.vm === restoredVM {
                    bridgeToStop = self.vsockBridge
                    self.vsockBridge = nil
                    consoleToClose = self.consoleLog
                    self.consoleLog = nil
                    self.vm = nil
                    self.retainedHandles.removeAll()
                    self.diskPath = nil
                    self.hasHostShares = false
                    self.saveRestoreSupported = false
                }
            }
            (bridgeToStop ?? bridge)?.stop()
            (consoleToClose ?? built.consoleLog)?.closeAndFlush()
            throw RunnerError(.vzError, "vm.restoreMachineStateFrom() failed: \(formatError(err))")
        }

        let resumeErr = runOnVMQueue { done in
            if self.isShuttingDown {
                done(RunnerError(.vzError, "runner is shutting down"))
                return
            }
            restoredVM.resume { result in
                switch result {
                case .success:
                    done(nil)
                case .failure(let err):
                    done(err)
                }
            }
        }
        if let err = resumeErr {
            stopVMInternal(targetVM: restoredVM, gracefulTimeoutMs: 0)
            bridge?.stop()
            throw RunnerError(.vzError, "vm.resume() after restore failed: \(formatError(err))")
        }

        var canAccept = false
        vmQueue.sync {
            canAccept = !self.isShuttingDown && !self.vmStopped && self.vm === restoredVM
        }
        if !canAccept {
            stopVMInternal(targetVM: restoredVM, gracefulTimeoutMs: 0)
            throw RunnerError(.vzError, "runner is shutting down")
        }

        bridge?.startAccepting(vm: restoredVM)

        return RestoreAndResumeData(
            pid: getpid(),
            machineIdB64: built.machineIdB64,
            mac: built.macAddress,
            rosettaAttached: built.rosettaAttached
        )
    }

    func stop(timeoutMs: Int) throws {
        opLock.lock()
        defer { opLock.unlock() }

        var activeVM: VZVirtualMachine?
        var vmState: VZVirtualMachine.State = .stopped
        var stoppedFlag = false

        vmQueue.sync {
            activeVM = self.vm
            if let v = activeVM {
                vmState = v.state
            }
            stoppedFlag = self.vmStopped
        }

        guard let targetVM = activeVM, !stoppedFlag, vmState != .stopped else {
            throw RunnerError(.notRunning, "no running or paused VM to stop")
        }

        stopVMInternal(targetVM: targetVM, gracefulTimeoutMs: timeoutMs)
    }

    func hasActiveVM() -> Bool {
        var active = false
        vmQueue.sync {
            active = (self.vm != nil && !self.vmStopped)
        }
        return active
    }

    func shutdownImmediately() {
        var activeVM: VZVirtualMachine?
        var bridgeToStop: VsockBridge?
        var consoleToClose: BoundedConsoleLog?

        vmQueue.sync {
            self.isShuttingDown = true
            self.isHostInitiatedStop = true
            // Wake any in-flight stop(timeoutMs:) waiting on requestStop().
            self.stopWaitSemaphore?.signal()
            activeVM = self.vm
            bridgeToStop = self.vsockBridge
            consoleToClose = self.consoleLog
        }

        if let targetVM = activeVM {
            stopVMInternal(targetVM: targetVM, gracefulTimeoutMs: 0)
        } else {
            bridgeToStop?.stop()
            consoleToClose?.closeAndFlush()
        }
    }

    private func stopVMInternal(targetVM: VZVirtualMachine, gracefulTimeoutMs: Int) {
        let waitSem = DispatchSemaphore(value: 0)
        var requestedGraceful = false
        var initialState: VZVirtualMachine.State = .stopped

        vmQueue.sync {
            self.isHostInitiatedStop = true
            self.stopWaitSemaphore = waitSem
            initialState = targetVM.state
            if initialState == .running && gracefulTimeoutMs > 0 && targetVM.canRequestStop {
                do {
                    try targetVM.requestStop()
                    requestedGraceful = true
                } catch {
                    logDiagnostic("requestStop() failed, falling back to stop(): \(formatError(error))")
                }
            }
        }

        var stoppedGracefully = false
        if requestedGraceful {
            let timeout = DispatchTime.now() + .milliseconds(gracefulTimeoutMs)
            stoppedGracefully = (waitSem.wait(timeout: timeout) == .success)
        }

        if !stoppedGracefully {
            let forceSem = DispatchSemaphore(value: 0)
            vmQueue.async {
                if targetVM.canStop {
                    targetVM.stop { err in
                        if let err = err {
                            logDiagnostic("vm.stop() error: \(formatError(err))")
                        }
                        forceSem.signal()
                    }
                } else {
                    forceSem.signal()
                }
            }
            _ = forceSem.wait(timeout: .now() + 5.0)
        }

        var bridgeToStop: VsockBridge?
        var consoleToClose: BoundedConsoleLog?
        vmQueue.sync {
            self.vmStopped = true
            self.stopWaitSemaphore = nil
            bridgeToStop = self.vsockBridge
            self.vsockBridge = nil
            consoleToClose = self.consoleLog
            self.consoleLog = nil
            self.vm = nil
            self.retainedHandles.removeAll()
        }

        bridgeToStop?.stop()
        consoleToClose?.closeAndFlush()
    }

    private func runOnVMQueue(_ body: @escaping (@escaping (Error?) -> Void) -> Void) -> Error? {
        let sem = DispatchSemaphore(value: 0)
        var capturedError: Error?
        vmQueue.async {
            body { err in
                capturedError = err
                sem.signal()
            }
        }
        sem.wait()
        return capturedError
    }

    // MARK: - VZVirtualMachineDelegate

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        // Invoked on vmQueue: never block vmQueue on bridge/console drain or stdout pipe writes.
        vmStopped = true
        let hostInitiated = isHostInitiatedStop
        let sem = stopWaitSemaphore
        let bridge = vsockBridge
        vsockBridge = nil
        let console = consoleLog
        consoleLog = nil

        if let bridge = bridge {
            bridge.beginStopNonBlocking()
            DispatchQueue.global(qos: .utility).async {
                bridge.finishStopDrain()
            }
        }
        console?.closeWriteEndNonBlocking()

        if hostInitiated {
            sem?.signal()
            if let console = console {
                DispatchQueue.global(qos: .utility).async {
                    console.waitForDrain()
                }
            }
        } else {
            let outputWriter = writer
            eventOutputQueue.async {
                console?.waitForDrain()
                outputWriter.writeGuestStopped(reason: "poweroff", error: nil)
            }
        }
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        // Invoked on vmQueue: never block vmQueue on bridge/console drain or stdout pipe writes.
        vmStopped = true
        let hostInitiated = isHostInitiatedStop
        let sem = stopWaitSemaphore
        let bridge = vsockBridge
        vsockBridge = nil
        let console = consoleLog
        consoleLog = nil

        if let bridge = bridge {
            bridge.beginStopNonBlocking()
            DispatchQueue.global(qos: .utility).async {
                bridge.finishStopDrain()
            }
        }
        console?.closeWriteEndNonBlocking()

        if hostInitiated {
            sem?.signal()
            if let console = console {
                DispatchQueue.global(qos: .utility).async {
                    console.waitForDrain()
                }
            }
        } else {
            let outputWriter = writer
            let errText = formatError(error)
            eventOutputQueue.async {
                console?.waitForDrain()
                outputWriter.writeGuestStopped(reason: "error", error: errText)
            }
        }
    }
}
