import Darwin
import Foundation

// Ignore SIGPIPE so broken Unix/vsock connections return EPIPE instead of terminating the runner.
signal(SIGPIPE, SIG_IGN)

private func parseCLIArguments() {
    let args = Array(CommandLine.arguments.dropFirst())
    if args.isEmpty {
        return
    }
    if args == ["--version-json"] {
        let writer = ProtocolWriter()
        let payload = VersionJSONResponse(
            protocolVersion: BuildInfo.protocolVersion,
            build: BuildMetadata(
                version: BuildInfo.version,
                buildKey: BuildInfo.buildKey,
                sourceRevision: BuildInfo.sourceRevision
            )
        )
        writer.writeLine(payload)
        exit(0)
    }
    if args == ["--help"] || args == ["-h"] {
        logDiagnostic("usage: local-sandbox-vz [--version-json]")
        exit(0)
    }
    logDiagnostic("unknown arguments: \(args.joined(separator: " "))")
    exit(2)
}

private final class StdinLineReader {
    private var buffer: [UInt8] = []
    private var eofReached = false

    func nextLine() -> String? {
        while true {
            if let newlineIdx = buffer.firstIndex(of: 0x0A) {
                var end = newlineIdx
                if end > 0 && buffer[end - 1] == 0x0D {
                    end -= 1
                }
                let lineBytes = Array(buffer[0..<end])
                buffer.removeSubrange(0...newlineIdx)
                return String(bytes: lineBytes, encoding: .utf8) ?? ""
            }
            if eofReached {
                if buffer.isEmpty {
                    return nil
                }
                let lineBytes = buffer
                buffer.removeAll(keepingCapacity: false)
                return String(bytes: lineBytes, encoding: .utf8) ?? ""
            }

            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.read(STDIN_FILENO, &chunk, chunk.count)
            if n > 0 {
                buffer.append(contentsOf: chunk[0..<n])
            } else if n == 0 {
                eofReached = true
            } else if errno == EINTR {
                continue
            } else {
                eofReached = true
            }
        }
    }
}

parseCLIArguments()

let writer = ProtocolWriter()
let vmManager = VMManager(writer: writer)

let shutdownLock = NSLock()
var isShuttingDown = false
private let shutdownOwnerHoldSemaphore = DispatchSemaphore(value: 0)

func performCleanShutdownAndExit(reason: String, code: Int32) -> Never {
    shutdownLock.lock()
    if isShuttingDown {
        shutdownLock.unlock()
        // Another thread/signal already owns teardown; block indefinitely so it can finish and exit.
        shutdownOwnerHoldSemaphore.wait()
        exit(code)
    }
    isShuttingDown = true
    shutdownLock.unlock()

    logDiagnostic("shutting down (\(reason))")
    vmManager.shutdownImmediately()
    exit(code)
}

// Install deterministic GCD signal handlers for SIGTERM and SIGINT.
signal(SIGTERM, SIG_IGN)
signal(SIGINT, SIG_IGN)

let signalQueue = DispatchQueue(label: "local-sandbox-vz.signals")
let sigtermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: signalQueue)
sigtermSource.setEventHandler {
    performCleanShutdownAndExit(reason: "SIGTERM", code: 0)
}
sigtermSource.resume()

let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: signalQueue)
sigintSource.setEventHandler {
    performCleanShutdownAndExit(reason: "SIGINT", code: 0)
}
sigintSource.resume()

private let commandQueue = DispatchQueue(label: "local-sandbox-vz.commands")
private let pendingWorkLock = NSLock()
private var pendingVMCommands = 0

private func isVMLifecycleCommand(_ command: Command) -> Bool {
    switch command {
    case .capabilities:
        return false
    case .start, .pauseAndSave, .resume, .restoreAndResume, .stop:
        return true
    }
}

private func hasPendingVMCommands() -> Bool {
    pendingWorkLock.lock()
    defer { pendingWorkLock.unlock() }
    return pendingVMCommands > 0
}

private func executeLine(_ trimmed: String) {
    switch parseRequestLine(trimmed) {
    case .error(let id, let code, let message):
        commandQueue.async {
            writer.writeError(id: id, code: code, message: message)
        }
    case .valid(let request):
        let tracksVMWork = isVMLifecycleCommand(request.command)
        if tracksVMWork {
            pendingWorkLock.lock()
            pendingVMCommands += 1
            pendingWorkLock.unlock()
        }
        commandQueue.async {
            defer {
                if tracksVMWork {
                    pendingWorkLock.lock()
                    pendingVMCommands -= 1
                    pendingWorkLock.unlock()
                }
            }
            do {
                switch request.command {
                case .capabilities:
                    let caps = probeCapabilities()
                    writer.writeSuccess(id: request.id, data: caps)
                case .start(let cfg):
                    let data = try vmManager.start(cfg)
                    writer.writeSuccess(id: request.id, data: data)
                case .pauseAndSave(let saveReq):
                    let data = try vmManager.pauseAndSave(saveReq)
                    writer.writeSuccess(id: request.id, data: data)
                case .resume:
                    try vmManager.resume()
                    writer.writeSuccess(id: request.id, data: EmptyData())
                case .restoreAndResume(let restoreReq):
                    let data = try vmManager.restoreAndResume(restoreReq)
                    writer.writeSuccess(id: request.id, data: data)
                case .stop(let stopReq):
                    try vmManager.stop(timeoutMs: stopReq.timeoutMs)
                    writer.writeSuccess(id: request.id, data: EmptyData())
                    shutdownLock.lock()
                    isShuttingDown = true
                    shutdownLock.unlock()
                    exit(0)
                }
            } catch let err as RunnerError {
                writer.writeError(id: request.id, code: err.code, message: err.message)
            } catch {
                writer.writeError(id: request.id, code: .vzError, message: formatError(error))
            }
        }
    }
}

private let reader = StdinLineReader()

// Read stdin continuously on the main thread while VM commands run on commandQueue,
// so owner stdin EOF triggers immediate cleanup even if a VM operation is blocked.
while let rawLine = reader.nextLine() {
    let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty {
        continue
    }
    executeLine(trimmed)
}

// If no VM is active and no VM lifecycle command is in flight (e.g. piped `capabilities`
// followed by immediate EOF), flush any queued stateless replies before exiting.
if !hasPendingVMCommands() && !vmManager.hasActiveVM() {
    commandQueue.sync {}
}

// Stdin reached EOF (owner disconnected): stop any active VM and remove vsock socket cleanly.
performCleanShutdownAndExit(reason: "stdin EOF", code: 0)
