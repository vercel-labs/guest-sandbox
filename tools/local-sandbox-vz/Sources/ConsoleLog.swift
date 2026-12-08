import Darwin
import Foundation

/// Pipe-backed serial console sink that bounds host disk usage at `maxBytes`
/// while continuously draining guest output so the virtio console never stalls.
final class BoundedConsoleLog: @unchecked Sendable {
    static let maxBytes: UInt64 = 4 * 1024 * 1024

    let guestWriteHandle: FileHandle
    private let lock = NSLock()
    private let drainDone = DispatchGroup()
    private var closed = false

    init(path: String, maxBytes: UInt64 = BoundedConsoleLog.maxBytes) throws {
        let fileFd = Darwin.open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        guard fileFd >= 0 else {
            throw RunnerError(
                .ioError,
                "failed to open console_log '\(path)': \(formatErrno(errno))"
            )
        }
        let fileFlags = fcntl(fileFd, F_GETFD)
        if fileFlags >= 0 {
            _ = fcntl(fileFd, F_SETFD, fileFlags | FD_CLOEXEC)
        }

        var st = stat()
        guard fstat(fileFd, &st) == 0 else {
            let err = errno
            _ = Darwin.close(fileFd)
            throw RunnerError(.ioError, "fstat('\(path)') failed: \(formatErrno(err))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            _ = Darwin.close(fileFd)
            throw RunnerError(.ioError, "console_log '\(path)' must be a regular file")
        }
        let initialBytes: UInt64 = st.st_size > 0 ? UInt64(st.st_size) : 0

        var pipeFds: [Int32] = [-1, -1]
        guard Darwin.pipe(&pipeFds) == 0 else {
            let err = errno
            _ = Darwin.close(fileFd)
            throw RunnerError(.ioError, "pipe() failed for console_log: \(formatErrno(err))")
        }

        for fd in pipeFds {
            let flags = fcntl(fd, F_GETFD)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFD, flags | FD_CLOEXEC)
            }
        }

        let readFd = pipeFds[0]
        let writeFd = pipeFds[1]
        self.guestWriteHandle = FileHandle(fileDescriptor: writeFd, closeOnDealloc: true)

        drainDone.enter()
        let group = drainDone
        Thread.detachNewThread {
            defer {
                _ = Darwin.close(readFd)
                _ = Darwin.close(fileFd)
                group.leave()
            }
            BoundedConsoleLog.drainLoop(
                readFd: readFd,
                fileFd: fileFd,
                initialBytes: initialBytes,
                maxBytes: maxBytes
            )
        }
    }

    func closeWriteEndNonBlocking() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        try? guestWriteHandle.close()
    }

    func waitForDrain() {
        _ = drainDone.wait(timeout: .now() + 1.0)
    }

    func closeAndFlush() {
        closeWriteEndNonBlocking()
        waitForDrain()
    }

    deinit {
        closeAndFlush()
    }

    private static func writeAll(fd: Int32, bytes: UnsafePointer<UInt8>, count: Int) -> Bool {
        var written = 0
        while written < count {
            let rc = Darwin.write(fd, bytes.advanced(by: written), count - written)
            if rc > 0 {
                written += rc
            } else if rc < 0 && errno == EINTR {
                continue
            } else {
                return false
            }
        }
        return true
    }

    private static func drainLoop(
        readFd: Int32,
        fileFd: Int32,
        initialBytes: UInt64,
        maxBytes: UInt64
    ) {
        let noticeBytes = Array("\n[local-sandbox-vz: console_log truncated at \(maxBytes) bytes]\n".utf8)
        let noticeLen = UInt64(noticeBytes.count)
        let payloadLimit = maxBytes >= noticeLen ? (maxBytes - noticeLen) : 0

        var bytesWritten = initialBytes
        var capped = (initialBytes >= maxBytes)
        var writeFailed = false
        var buf = [UInt8](repeating: 0, count: 8_192)

        while true {
            let n = Darwin.read(readFd, &buf, buf.count)
            if n > 0 {
                if capped || writeFailed {
                    continue
                }
                if bytesWritten < payloadLimit {
                    let allowed = Int(min(UInt64(n), payloadLimit - bytesWritten))
                    let ok = buf.withUnsafeBufferPointer { ptr -> Bool in
                        guard let base = ptr.baseAddress else { return true }
                        return writeAll(fd: fileFd, bytes: base, count: allowed)
                    }
                    if !ok {
                        writeFailed = true
                        continue
                    }
                    bytesWritten += UInt64(allowed)
                    if allowed < n {
                        let noticeOk = noticeBytes.withUnsafeBufferPointer { ptr -> Bool in
                            guard let base = ptr.baseAddress else { return true }
                            return writeAll(fd: fileFd, bytes: base, count: ptr.count)
                        }
                        if noticeOk {
                            bytesWritten += noticeLen
                        } else {
                            writeFailed = true
                        }
                        capped = true
                    }
                } else if bytesWritten + noticeLen <= maxBytes {
                    let noticeOk = noticeBytes.withUnsafeBufferPointer { ptr -> Bool in
                        guard let base = ptr.baseAddress else { return true }
                        return writeAll(fd: fileFd, bytes: base, count: ptr.count)
                    }
                    if noticeOk {
                        bytesWritten += noticeLen
                    } else {
                        writeFailed = true
                    }
                    capped = true
                } else {
                    let allowed = Int(min(UInt64(n), maxBytes - bytesWritten))
                    if allowed > 0 {
                        let ok = buf.withUnsafeBufferPointer { ptr -> Bool in
                            guard let base = ptr.baseAddress else { return true }
                            return writeAll(fd: fileFd, bytes: base, count: allowed)
                        }
                        if !ok {
                            writeFailed = true
                            continue
                        }
                        bytesWritten += UInt64(allowed)
                    }
                    if bytesWritten >= maxBytes {
                        capped = true
                    }
                }
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                break
            }
        }
    }
}
