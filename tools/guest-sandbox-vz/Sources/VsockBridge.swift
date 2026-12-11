import Darwin
import Foundation
import Virtualization

private let vsockGuestPort: UInt32 = 1024
private let bridgeMaxBufferBytes = 65_536
private let bridgeReadChunkBytes = 16_384
private let bridgeMaxConcurrentConnections = 256
private let bridgeHalfClosePollMs: Int32 = 250
private let bridgeHalfCloseIdleTimeoutMs: Int64 = 5_000
private let bridgeHalfCloseMaxDurationMs: Int64 = 15_000

private func monotonicTimeMs() -> Int64 {
    var ts = timespec()
    clock_gettime(CLOCK_MONOTONIC, &ts)
    return Int64(ts.tv_sec) * 1_000 + Int64(ts.tv_nsec) / 1_000_000
}

/// Returns true on macOS/BSD AF_UNIX SOCK_STREAM only when the peer has fully closed its socket
/// (`close()`), and false when the peer merely half-closed its write side (`shutdown(SHUT_WR)`).
private func isUnixPeerClosed(_ fd: Int32) -> Bool {
    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
    let rc = Darwin.poll(&pfd, 1, 0)
    if rc > 0 {
        return (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0
    }
    return false
}

private func setFDCloseOnExec(_ fd: Int32) {
    let flags = fcntl(fd, F_GETFD)
    if flags >= 0 {
        _ = fcntl(fd, F_SETFD, flags | FD_CLOEXEC)
    }
}

@discardableResult
private func setFDNonBlocking(_ fd: Int32) -> Bool {
    let flags = fcntl(fd, F_GETFL)
    guard flags >= 0 else { return false }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
}

private func setNoSigPipe(_ fd: Int32) {
    var one: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
}

final class VsockBridge: @unchecked Sendable {
    let socketPath: String
    private let vmQueue: DispatchQueue
    private let acceptQueue = DispatchQueue(label: "guest-sandbox-vz.vsock.accept")
    private let stateLock = NSLock()
    private let activeConnections = DispatchGroup()

    private weak var vm: VZVirtualMachine?
    private var listenFd: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var cancelReadFd: Int32 = -1
    private var cancelWriteFd: Int32 = -1
    private var stopped = false
    private var ownsSocketPath = false
    private var unlinked = false
    private var activeConnectionCount = 0

    static func validateSocketPathAvailable(_ socketPath: String) throws {
        let addr = sockaddr_un()
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathCString = Array(socketPath.utf8CString)
        guard pathCString.count <= maxPathLen else {
            throw RunnerError(
                .invalidRequest,
                "vsock_socket path is too long (\(pathCString.count - 1) bytes, max \(maxPathLen - 1))"
            )
        }

        // Refuse to overwrite or remove any pre-existing path (regular file, symlink, or socket).
        var st = stat()
        if lstat(socketPath, &st) == 0 {
            throw RunnerError(
                .ioError,
                "vsock_socket path '\(socketPath)' already exists; refusing to overwrite"
            )
        }
    }

    init(socketPath: String, vmQueue: DispatchQueue) throws {
        self.socketPath = socketPath
        self.vmQueue = vmQueue

        try VsockBridge.validateSocketPathAvailable(socketPath)

        var addr = sockaddr_un()
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathCString = Array(socketPath.utf8CString)

        var pipeFds: [Int32] = [-1, -1]
        guard pipe(&pipeFds) == 0 else {
            throw RunnerError(.ioError, "pipe() failed for vsock bridge: \(formatErrno(errno))")
        }
        setFDCloseOnExec(pipeFds[0])
        setFDCloseOnExec(pipeFds[1])
        setFDNonBlocking(pipeFds[0])
        setFDNonBlocking(pipeFds[1])
        self.cancelReadFd = pipeFds[0]
        self.cancelWriteFd = pipeFds[1]

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            close(pipeFds[0])
            close(pipeFds[1])
            self.cancelReadFd = -1
            self.cancelWriteFd = -1
            throw RunnerError(.ioError, "socket(AF_UNIX) failed: \(formatErrno(err))")
        }
        setFDCloseOnExec(fd)

        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPathPtr in
            sunPathPtr.withMemoryRebound(to: CChar.self, capacity: maxPathLen) { dst in
                pathCString.withUnsafeBufferPointer { src in
                    if let base = src.baseAddress {
                        _ = memcpy(dst, base, pathCString.count)
                    }
                }
            }
        }

        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if bindRc != 0 {
            let err = errno
            close(fd)
            close(pipeFds[0])
            close(pipeFds[1])
            self.cancelReadFd = -1
            self.cancelWriteFd = -1
            throw RunnerError(
                .ioError,
                "bind('\(socketPath)') failed: \(formatErrno(err))"
            )
        }
        self.ownsSocketPath = true

        // Enforce 0600 permissions before calling listen().
        if chmod(socketPath, 0o600) != 0 {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            self.unlinked = true
            close(pipeFds[0])
            close(pipeFds[1])
            self.cancelReadFd = -1
            self.cancelWriteFd = -1
            throw RunnerError(
                .ioError,
                "chmod(0600, '\(socketPath)') failed: \(formatErrno(err))"
            )
        }

        if Darwin.listen(fd, 128) != 0 {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            self.unlinked = true
            close(pipeFds[0])
            close(pipeFds[1])
            self.cancelReadFd = -1
            self.cancelWriteFd = -1
            throw RunnerError(
                .ioError,
                "listen('\(socketPath)') failed: \(formatErrno(err))"
            )
        }

        guard setFDNonBlocking(fd) else {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            self.unlinked = true
            close(pipeFds[0])
            close(pipeFds[1])
            self.cancelReadFd = -1
            self.cancelWriteFd = -1
            throw RunnerError(.ioError, "fcntl(O_NONBLOCK) failed: \(formatErrno(err))")
        }

        self.listenFd = fd
    }

    func startAccepting(vm: VZVirtualMachine) {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopped, listenFd >= 0, acceptSource == nil else { return }

        self.vm = vm
        let fdToAccept = listenFd
        let source = DispatchSource.makeReadSource(fileDescriptor: fdToAccept, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingConnections(listenFd: fdToAccept)
        }
        source.setCancelHandler {
            _ = Darwin.close(fdToAccept)
        }
        self.acceptSource = source
        source.resume()
    }

    func beginStopNonBlocking() {
        var sourceToCancel: DispatchSourceRead?
        var rawListenToClose: Int32 = -1

        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        vm = nil

        if cancelWriteFd >= 0 {
            _ = Darwin.close(cancelWriteFd)
            cancelWriteFd = -1
        }
        if ownsSocketPath && !unlinked {
            _ = unlink(socketPath)
            unlinked = true
        }
        if let src = acceptSource {
            sourceToCancel = src
            acceptSource = nil
            listenFd = -1
        } else if listenFd >= 0 {
            rawListenToClose = listenFd
            listenFd = -1
        }
        stateLock.unlock()

        sourceToCancel?.cancel()
        if rawListenToClose >= 0 {
            _ = Darwin.close(rawListenToClose)
        }
    }

    func finishStopDrain() {
        // Wait briefly for bridged connections to observe cancelPipe EOF and close their FDs.
        let drained = activeConnections.wait(timeout: .now() + 1.0) == .success
        if drained {
            stateLock.lock()
            if cancelReadFd >= 0 {
                _ = Darwin.close(cancelReadFd)
                cancelReadFd = -1
            }
            stateLock.unlock()
        }
    }

    func stop() {
        beginStopNonBlocking()
        finishStopDrain()
    }

    deinit {
        stop()
    }

    private func acceptPendingConnections(listenFd: Int32) {
        while true {
            let clientFd = Darwin.accept(listenFd, nil, nil)
            if clientFd < 0 {
                if errno == EINTR {
                    continue
                }
                // EAGAIN / EWOULDBLOCK or closed listener.
                break
            }
            setFDCloseOnExec(clientFd)
            setNoSigPipe(clientFd)
            guard setFDNonBlocking(clientFd) else {
                _ = Darwin.close(clientFd)
                continue
            }
            handleAcceptedClient(clientFd: clientFd)
        }
    }

    private func releaseConnectionSlot() {
        stateLock.lock()
        if activeConnectionCount > 0 {
            activeConnectionCount -= 1
        }
        stateLock.unlock()
        activeConnections.leave()
    }

    private func handleAcceptedClient(clientFd: Int32) {
        stateLock.lock()
        let isStopped = stopped
        let targetVM = vm
        let cancelFd = cancelReadFd
        let atCapacity = activeConnectionCount >= bridgeMaxConcurrentConnections
        if !isStopped, targetVM != nil, cancelFd >= 0, !atCapacity {
            activeConnectionCount += 1
            activeConnections.enter()
        } else {
            stateLock.unlock()
            if atCapacity {
                logDiagnostic(
                    "vsock bridge at max concurrent connection limit (\(bridgeMaxConcurrentConnections)); rejecting client"
                )
            }
            _ = Darwin.close(clientFd)
            return
        }
        stateLock.unlock()

        guard let vmRef = targetVM else {
            _ = Darwin.close(clientFd)
            releaseConnectionSlot()
            return
        }

        vmQueue.async { [weak self] in
            guard let self = self else {
                _ = Darwin.close(clientFd)
                return
            }

            self.stateLock.lock()
            let stillActive = !self.stopped
            self.stateLock.unlock()

            guard stillActive,
                  vmRef.state == .running,
                  let sockDev = vmRef.socketDevices.first as? VZVirtioSocketDevice
            else {
                _ = Darwin.close(clientFd)
                self.releaseConnectionSlot()
                return
            }

            sockDev.connect(toPort: vsockGuestPort) { [weak self] result in
                guard let self = self else {
                    _ = Darwin.close(clientFd)
                    return
                }
                switch result {
                case .failure(let err):
                    logDiagnostic("vsock connect(port=\(vsockGuestPort)) failed: \(formatError(err))")
                    _ = Darwin.close(clientFd)
                    self.releaseConnectionSlot()
                case .success(let vsockConn):
                    self.stateLock.lock()
                    let canBridge = !self.stopped && self.cancelReadFd >= 0
                    let currentCancelFd = self.cancelReadFd
                    self.stateLock.unlock()

                    guard canBridge else {
                        _ = Darwin.close(clientFd)
                        vsockConn.close()
                        self.releaseConnectionSlot()
                        return
                    }

                    Thread.detachNewThread { [weak self] in
                        defer {
                            _ = Darwin.close(clientFd)
                            vsockConn.close()
                            self?.releaseConnectionSlot()
                        }
                        VsockBridge.runBridgeLoop(
                            clientFd: clientFd,
                            vsockConn: vsockConn,
                            cancelReadFd: currentCancelFd
                        )
                    }
                }
            }
        }
    }

    private static func runBridgeLoop(
        clientFd: Int32,
        vsockConn: VZVirtioSocketConnection,
        cancelReadFd: Int32
    ) {
        withExtendedLifetime(vsockConn) {
            let vsockFd = vsockConn.fileDescriptor
            guard vsockFd >= 0 else { return }
            setNoSigPipe(vsockFd)
            guard setFDNonBlocking(vsockFd) else { return }

            var c2v: [UInt8] = []
            c2v.reserveCapacity(bridgeReadChunkBytes)
            var c2vOffset = 0

            var v2c: [UInt8] = []
            v2c.reserveCapacity(bridgeReadChunkBytes)
            var v2cOffset = 0

            var readScratch = [UInt8](repeating: 0, count: bridgeReadChunkBytes)

            var clientReadEOF = false
            var vsockReadEOF = false
            var vsockWriteShutdown = false
            var clientWriteShutdown = false
            var halfCloseStartedMs: Int64? = nil
            var halfCloseLastProgressMs: Int64? = nil

            var pfds = [
                pollfd(fd: cancelReadFd, events: Int16(POLLIN), revents: 0),
                pollfd(fd: clientFd, events: 0, revents: 0),
                pollfd(fd: vsockFd, events: 0, revents: 0),
            ]

            while true {
                let c2vPending = c2v.count - c2vOffset
                let v2cPending = v2c.count - v2cOffset

                if clientReadEOF && c2vPending == 0 && !vsockWriteShutdown {
                    _ = Darwin.shutdown(vsockFd, SHUT_WR)
                    vsockWriteShutdown = true
                }
                if vsockReadEOF && v2cPending == 0 && !clientWriteShutdown {
                    _ = Darwin.shutdown(clientFd, SHUT_WR)
                    clientWriteShutdown = true
                }
                if vsockWriteShutdown && clientWriteShutdown {
                    break
                }

                // Once the host client has sent EOF, detect full peer close unconditionally via
                // POLLOUT probe (so a guest holding or stalling the vsock stream cannot pin this
                // thread/FDs), and enforce both a 5s idle drain timeout and a 15s absolute cap
                // against slow-trickle half-closed streams.
                if clientReadEOF {
                    let nowMs = monotonicTimeMs()
                    if halfCloseStartedMs == nil {
                        halfCloseStartedMs = nowMs
                    }
                    if halfCloseLastProgressMs == nil {
                        halfCloseLastProgressMs = nowMs
                    }
                    if isUnixPeerClosed(clientFd) {
                        break
                    }
                    if let lastProgress = halfCloseLastProgressMs,
                       nowMs - lastProgress >= bridgeHalfCloseIdleTimeoutMs
                    {
                        break
                    }
                    if let started = halfCloseStartedMs,
                       nowMs - started >= bridgeHalfCloseMaxDurationMs
                    {
                        break
                    }
                }

                var clientEvents: Int16 = 0
                if !clientReadEOF && c2vPending < bridgeMaxBufferBytes {
                    clientEvents |= Int16(POLLIN)
                }
                if v2cPending > 0 && !clientWriteShutdown {
                    clientEvents |= Int16(POLLOUT)
                }

                var vsockEvents: Int16 = 0
                if !vsockReadEOF && v2cPending < bridgeMaxBufferBytes {
                    vsockEvents |= Int16(POLLIN)
                }
                if c2vPending > 0 && !vsockWriteShutdown {
                    vsockEvents |= Int16(POLLOUT)
                }

                if clientEvents == 0 && vsockEvents == 0 {
                    break
                }

                pfds[0] = pollfd(fd: cancelReadFd, events: Int16(POLLIN), revents: 0)
                pfds[1] = pollfd(fd: clientEvents == 0 ? -1 : clientFd, events: clientEvents, revents: 0)
                pfds[2] = pollfd(fd: vsockEvents == 0 ? -1 : vsockFd, events: vsockEvents, revents: 0)

                let pollTimeoutMs: Int32 = clientReadEOF ? bridgeHalfClosePollMs : -1
                let rc = Darwin.poll(&pfds, 3, pollTimeoutMs)
                if rc < 0 {
                    if errno == EINTR {
                        continue
                    }
                    break
                }
                if rc == 0 {
                    continue
                }

                // Bridge shutdown signal.
                if pfds[0].revents != 0 {
                    break
                }

                // 1. Read from clientFd -> c2v
                let clientRevents = pfds[1].revents
                if !clientReadEOF && (clientRevents & Int16(POLLIN | POLLHUP)) != 0 {
                    let room = min(readScratch.count, bridgeMaxBufferBytes - (c2v.count - c2vOffset))
                    if room > 0 {
                        let n = Darwin.read(clientFd, &readScratch, room)
                        if n > 0 {
                            c2v.append(contentsOf: readScratch[0..<n])
                        } else if n == 0 {
                            clientReadEOF = true
                        } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                            clientReadEOF = true
                        }
                    }
                } else if !clientReadEOF && (clientRevents & Int16(POLLERR | POLLNVAL)) != 0 {
                    clientReadEOF = true
                }

                // 2. Read from vsockFd -> v2c
                let vsockRevents = pfds[2].revents
                if !vsockReadEOF && (vsockRevents & Int16(POLLIN | POLLHUP)) != 0 {
                    let room = min(readScratch.count, bridgeMaxBufferBytes - (v2c.count - v2cOffset))
                    if room > 0 {
                        let n = Darwin.read(vsockFd, &readScratch, room)
                        if n > 0 {
                            v2c.append(contentsOf: readScratch[0..<n])
                        } else if n == 0 {
                            vsockReadEOF = true
                        } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                            vsockReadEOF = true
                        }
                    }
                } else if !vsockReadEOF && (vsockRevents & Int16(POLLERR | POLLNVAL)) != 0 {
                    vsockReadEOF = true
                }

                // 3. Write c2v -> vsockFd
                if !vsockWriteShutdown && (c2v.count - c2vOffset) > 0 {
                    let remaining = c2v.count - c2vOffset
                    let written = c2v.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return 0 }
                        return Darwin.write(vsockFd, base.advanced(by: c2vOffset), remaining)
                    }
                    if written > 0 {
                        if clientReadEOF {
                            halfCloseLastProgressMs = monotonicTimeMs()
                        }
                        c2vOffset += written
                        if c2vOffset == c2v.count {
                            c2v.removeAll(keepingCapacity: true)
                            c2vOffset = 0
                        } else if c2vOffset >= bridgeReadChunkBytes || c2vOffset * 2 >= c2v.count {
                            c2v.removeFirst(c2vOffset)
                            c2vOffset = 0
                        }
                    } else if written < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                        c2v.removeAll(keepingCapacity: false)
                        c2vOffset = 0
                        clientReadEOF = true
                        vsockWriteShutdown = true
                        _ = Darwin.shutdown(clientFd, SHUT_RD)
                    }
                }

                // 4. Write v2c -> clientFd
                if !clientWriteShutdown && (v2c.count - v2cOffset) > 0 {
                    let remaining = v2c.count - v2cOffset
                    let written = v2c.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return 0 }
                        return Darwin.write(clientFd, base.advanced(by: v2cOffset), remaining)
                    }
                    if written > 0 {
                        if clientReadEOF {
                            halfCloseLastProgressMs = monotonicTimeMs()
                        }
                        v2cOffset += written
                        if v2cOffset == v2c.count {
                            v2c.removeAll(keepingCapacity: true)
                            v2cOffset = 0
                        } else if v2cOffset >= bridgeReadChunkBytes || v2cOffset * 2 >= v2c.count {
                            v2c.removeFirst(v2cOffset)
                            v2cOffset = 0
                        }
                    } else if written < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                        v2c.removeAll(keepingCapacity: false)
                        v2cOffset = 0
                        vsockReadEOF = true
                        clientWriteShutdown = true
                        _ = Darwin.shutdown(vsockFd, SHUT_RD)
                    }
                }
            }
        }
    }
}
