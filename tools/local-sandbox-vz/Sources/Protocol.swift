import CoreFoundation
import Darwin
import Foundation

enum ErrorCode: String, Encodable {
    case invalidRequest = "invalid_request"
    case unsupported = "unsupported"
    case alreadyStarted = "already_started"
    case notRunning = "not_running"
    case vzError = "vz_error"
    case ioError = "io_error"
}

struct RunnerError: Error {
    let code: ErrorCode
    let message: String

    init(_ code: ErrorCode, _ message: String) {
        self.code = code
        self.message = message
    }
}

func formatError(_ error: Error) -> String {
    if let runnerErr = error as? RunnerError {
        return runnerErr.message
    }
    let ns = error as NSError
    var parts = ["\(ns.domain)(\(ns.code)): \(ns.localizedDescription)"]
    if let reason = ns.localizedFailureReason, !reason.isEmpty {
        parts.append("reason: \(reason)")
    }
    if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError {
        parts.append("underlying: \(underlying.domain)(\(underlying.code)) \(underlying.localizedDescription)")
    }
    return parts.joined(separator: " | ")
}

func formatErrno(_ err: Int32) -> String {
    if let cStr = strerror(err) {
        return "\(String(cString: cStr)) (errno=\(err))"
    }
    return "errno=\(err)"
}

private func writeAll(fd: Int32, bytes: UnsafePointer<UInt8>, count: Int) {
    var written = 0
    while written < count {
        let rc = Darwin.write(fd, bytes.advanced(by: written), count - written)
        if rc > 0 {
            written += rc
        } else if rc < 0 && errno == EINTR {
            continue
        } else {
            break
        }
    }
}

private let stderrLock = NSLock()

func logDiagnostic(_ message: String) {
    let line = "[local-sandbox-vz] \(message)\n"
    let bytes = Array(line.utf8)
    stderrLock.lock()
    bytes.withUnsafeBufferPointer { ptr in
        if let base = ptr.baseAddress {
            writeAll(fd: STDERR_FILENO, bytes: base, count: ptr.count)
        }
    }
    stderrLock.unlock()
}

final class ProtocolWriter: @unchecked Sendable {
    private let lock = NSLock()
    private let encoder: JSONEncoder

    init() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        self.encoder = enc
    }

    func writeLine<T: Encodable>(_ payload: T) {
        lock.lock()
        defer { lock.unlock() }
        do {
            var data = try encoder.encode(payload)
            data.append(0x0A)
            data.withUnsafeBytes { raw in
                if let ptr = raw.bindMemory(to: UInt8.self).baseAddress {
                    writeAll(fd: STDOUT_FILENO, bytes: ptr, count: data.count)
                }
            }
        } catch {
            logDiagnostic("failed to encode JSON response: \(formatError(error))")
        }
    }

    func writeSuccess<DataPayload: Encodable>(id: UInt64, data: DataPayload) {
        writeLine(SuccessResponse(id: id, data: data))
    }

    func writeError(id: UInt64, code: ErrorCode, message: String) {
        writeLine(ErrorResponse(id: id, errorCode: code.rawValue, error: message))
    }

    func writeGuestStopped(reason: String, error: String?) {
        writeLine(GuestStoppedEvent(reason: reason, error: error))
    }
}

struct BuildMetadata: Encodable {
    let version: String
    let buildKey: String
    let sourceRevision: String

    enum CodingKeys: String, CodingKey {
        case version
        case buildKey = "build_key"
        case sourceRevision = "source_revision"
    }
}

struct VersionJSONResponse: Encodable {
    let protocolVersion: Int
    let build: BuildMetadata

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case build
    }
}

struct SuccessResponse<DataPayload: Encodable>: Encodable {
    let id: UInt64
    let ok: Bool = true
    let data: DataPayload
}

struct ErrorResponse: Encodable {
    let id: UInt64
    let ok: Bool = false
    let errorCode: String
    let error: String

    enum CodingKeys: String, CodingKey {
        case id
        case ok
        case errorCode = "error_code"
        case error
    }
}

struct EmptyData: Encodable {}

struct GuestStoppedEvent: Encodable {
    let event: String = "guest_stopped"
    let reason: String
    let error: String?

    enum CodingKeys: String, CodingKey {
        case event
        case reason
        case error
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(event, forKey: .event)
        try container.encode(reason, forKey: .reason)
        if let error = error {
            try container.encode(error, forKey: .error)
        } else {
            try container.encodeNil(forKey: .error)
        }
    }
}

struct CapabilitiesData: Encodable {
    let protocolVersion: Int
    let macosVersion: String
    let arch: String
    let virtualizationSupported: Bool
    let rosettaAvailable: Bool
    let nestedVirtualizationSupported: Bool
    let saveRestoreSupported: Bool
    let saveRestoreWithRosettaSupported: Bool

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case macosVersion = "macos_version"
        case arch
        case virtualizationSupported = "virtualization_supported"
        case rosettaAvailable = "rosetta_available"
        case nestedVirtualizationSupported = "nested_virtualization_supported"
        case saveRestoreSupported = "save_restore_supported"
        case saveRestoreWithRosettaSupported = "save_restore_with_rosetta_supported"
    }
}

struct StartData: Encodable {
    let pid: Int32
    let machineIdB64: String
    let mac: String?
    let rosettaAttached: Bool
    let saveRestoreSupported: Bool

    enum CodingKeys: String, CodingKey {
        case pid
        case machineIdB64 = "machine_id_b64"
        case mac
        case rosettaAttached = "rosetta_attached"
        case saveRestoreSupported = "save_restore_supported"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(pid, forKey: .pid)
        try container.encode(machineIdB64, forKey: .machineIdB64)
        if let mac = mac {
            try container.encode(mac, forKey: .mac)
        } else {
            try container.encodeNil(forKey: .mac)
        }
        try container.encode(rosettaAttached, forKey: .rosettaAttached)
        try container.encode(saveRestoreSupported, forKey: .saveRestoreSupported)
    }
}

struct PauseAndSaveData: Encodable {
    let statePath: String
    let snapshotDiskPath: String?

    enum CodingKeys: String, CodingKey {
        case statePath = "state_path"
        case snapshotDiskPath = "snapshot_disk_path"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(statePath, forKey: .statePath)
        if let snapshotDiskPath = snapshotDiskPath {
            try container.encode(snapshotDiskPath, forKey: .snapshotDiskPath)
        } else {
            try container.encodeNil(forKey: .snapshotDiskPath)
        }
    }
}

struct RestoreAndResumeData: Encodable {
    let pid: Int32
    let machineIdB64: String
    let mac: String?
    let rosettaAttached: Bool

    enum CodingKeys: String, CodingKey {
        case pid
        case machineIdB64 = "machine_id_b64"
        case mac
        case rosettaAttached = "rosetta_attached"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(pid, forKey: .pid)
        try container.encode(machineIdB64, forKey: .machineIdB64)
        if let mac = mac {
            try container.encode(mac, forKey: .mac)
        } else {
            try container.encodeNil(forKey: .mac)
        }
        try container.encode(rosettaAttached, forKey: .rosettaAttached)
    }
}

struct ShareSpec {
    let tag: String
    let hostPath: String
    let readOnly: Bool
}

struct VMConfigRequest {
    let kernel: String
    let initrd: String?
    let cmdline: String?
    let disk: String
    let vcpus: Int
    let memoryMib: UInt64
    let machineIdB64: String?
    let mac: String?
    let netFd: Int32?
    let vsockSocket: String?
    let consoleLog: String?
    let rosetta: Bool
    let shares: [ShareSpec]
}

struct PauseAndSaveRequest {
    let statePath: String
    let snapshotDiskPath: String?
}

struct RestoreAndResumeRequest {
    let statePath: String
    let vmConfig: VMConfigRequest
}

struct StopRequest {
    let timeoutMs: Int
}

enum Command {
    case capabilities
    case start(VMConfigRequest)
    case pauseAndSave(PauseAndSaveRequest)
    case resume
    case restoreAndResume(RestoreAndResumeRequest)
    case stop(StopRequest)
}

struct ParsedRequest {
    let id: UInt64
    let command: Command
}

enum ParseResult {
    case valid(ParsedRequest)
    case error(id: UInt64, code: ErrorCode, message: String)
}

// MARK: - Strict JSON Field Helpers

private func isJSONBool(_ value: Any) -> Bool {
    guard let num = value as? NSNumber else { return false }
    return CFGetTypeID(num) == CFBooleanGetTypeID()
}

private func parseUInt64(_ value: Any, field: String) throws -> UInt64 {
    guard let num = value as? NSNumber, !isJSONBool(value) else {
        throw RunnerError(.invalidRequest, "field '\(field)' must be a non-negative integer")
    }
    if CFNumberIsFloatType(num as CFNumber) {
        throw RunnerError(.invalidRequest, "field '\(field)' must be an integer, not a float")
    }
    if num.compare(NSNumber(value: 0)) == .orderedAscending {
        throw RunnerError(.invalidRequest, "field '\(field)' must be a non-negative integer")
    }
    return num.uint64Value
}

private func parseInt(_ value: Any, field: String) throws -> Int {
    let u = try parseUInt64(value, field: field)
    guard u <= UInt64(Int.max) else {
        throw RunnerError(.invalidRequest, "field '\(field)' is out of range")
    }
    return Int(u)
}

private func requiredNonEmptyString(_ dict: [String: Any], _ key: String) throws -> String {
    guard let raw = dict[key], !(raw is NSNull) else {
        throw RunnerError(.invalidRequest, "missing required field '\(key)'")
    }
    guard let s = raw as? String, !s.isEmpty else {
        throw RunnerError(.invalidRequest, "field '\(key)' must be a non-empty string")
    }
    return s
}

private func optionalNonEmptyString(_ dict: [String: Any], _ key: String) throws -> String? {
    guard let raw = dict[key], !(raw is NSNull) else {
        return nil
    }
    guard let s = raw as? String, !s.isEmpty else {
        throw RunnerError(.invalidRequest, "field '\(key)' must be a non-empty string or null")
    }
    return s
}

private func optionalString(_ dict: [String: Any], _ key: String) throws -> String? {
    guard let raw = dict[key], !(raw is NSNull) else {
        return nil
    }
    guard let s = raw as? String else {
        throw RunnerError(.invalidRequest, "field '\(key)' must be a string or null")
    }
    return s
}

private func optionalBool(_ dict: [String: Any], _ key: String, default defaultValue: Bool) throws -> Bool {
    guard let raw = dict[key], !(raw is NSNull) else {
        return defaultValue
    }
    guard isJSONBool(raw), let b = raw as? Bool else {
        throw RunnerError(.invalidRequest, "field '\(key)' must be a boolean")
    }
    return b
}

private func parseVMConfigRequest(_ dict: [String: Any]) throws -> VMConfigRequest {
    let kernel = try requiredNonEmptyString(dict, "kernel")
    let initrd = try optionalNonEmptyString(dict, "initrd")
    let cmdline = try optionalString(dict, "cmdline")
    let disk = try requiredNonEmptyString(dict, "disk")

    guard let rawVcpus = dict["vcpus"], !(rawVcpus is NSNull) else {
        throw RunnerError(.invalidRequest, "missing required field 'vcpus'")
    }
    let vcpus = try parseInt(rawVcpus, field: "vcpus")
    guard vcpus >= 1 else {
        throw RunnerError(.invalidRequest, "field 'vcpus' must be >= 1")
    }

    guard let rawMem = dict["memory_mib"], !(rawMem is NSNull) else {
        throw RunnerError(.invalidRequest, "missing required field 'memory_mib'")
    }
    let memoryMib = try parseUInt64(rawMem, field: "memory_mib")
    guard memoryMib >= 1 else {
        throw RunnerError(.invalidRequest, "field 'memory_mib' must be >= 1")
    }

    let machineIdB64 = try optionalNonEmptyString(dict, "machine_id_b64")
    let mac = try optionalNonEmptyString(dict, "mac")

    var netFd: Int32? = nil
    if let rawNetFd = dict["net_fd"], !(rawNetFd is NSNull) {
        let fdVal = try parseInt(rawNetFd, field: "net_fd")
        guard fdVal >= 3 && fdVal <= Int(Int32.max) else {
            throw RunnerError(.invalidRequest, "field 'net_fd' must be an integer >= 3")
        }
        netFd = Int32(fdVal)
    }

    let vsockSocket = try optionalNonEmptyString(dict, "vsock_socket")
    let consoleLog = try optionalNonEmptyString(dict, "console_log")
    let rosetta = try optionalBool(dict, "rosetta", default: true)

    var shares: [ShareSpec] = []
    if let rawShares = dict["shares"], !(rawShares is NSNull) {
        guard let arr = rawShares as? [Any] else {
            throw RunnerError(.invalidRequest, "field 'shares' must be an array")
        }
        for (idx, item) in arr.enumerated() {
            guard let obj = item as? [String: Any] else {
                throw RunnerError(.invalidRequest, "shares[\(idx)] must be an object")
            }
            let tag = try requiredNonEmptyString(obj, "tag")
            let hostPath = try requiredNonEmptyString(obj, "host_path")
            let readOnly = try optionalBool(obj, "read_only", default: false)
            shares.append(ShareSpec(tag: tag, hostPath: hostPath, readOnly: readOnly))
        }
    }

    return VMConfigRequest(
        kernel: kernel,
        initrd: initrd,
        cmdline: cmdline,
        disk: disk,
        vcpus: vcpus,
        memoryMib: memoryMib,
        machineIdB64: machineIdB64,
        mac: mac,
        netFd: netFd,
        vsockSocket: vsockSocket,
        consoleLog: consoleLog,
        rosetta: rosetta,
        shares: shares
    )
}

func parseRequestLine(_ line: String) -> ParseResult {
    guard let data = line.data(using: .utf8) else {
        return .error(id: 0, code: .invalidRequest, message: "request line is not valid UTF-8")
    }
    let parsed: Any
    do {
        parsed = try JSONSerialization.jsonObject(with: data, options: [])
    } catch {
        return .error(id: 0, code: .invalidRequest, message: "invalid JSON: \(error.localizedDescription)")
    }
    guard let dict = parsed as? [String: Any] else {
        return .error(id: 0, code: .invalidRequest, message: "request must be a JSON object")
    }

    guard let rawId = dict["id"], !(rawId is NSNull) else {
        return .error(id: 0, code: .invalidRequest, message: "missing required field 'id'")
    }
    let id: UInt64
    do {
        id = try parseUInt64(rawId, field: "id")
    } catch let err as RunnerError {
        return .error(id: 0, code: err.code, message: err.message)
    } catch {
        return .error(id: 0, code: .invalidRequest, message: formatError(error))
    }

    guard let op = dict["op"] as? String, !op.isEmpty else {
        return .error(id: id, code: .invalidRequest, message: "missing required string field 'op'")
    }

    do {
        switch op {
        case "capabilities":
            return .valid(ParsedRequest(id: id, command: .capabilities))
        case "start":
            let cfg = try parseVMConfigRequest(dict)
            return .valid(ParsedRequest(id: id, command: .start(cfg)))
        case "pause_and_save":
            let statePath = try requiredNonEmptyString(dict, "state_path")
            let snapshotDiskPath = try optionalNonEmptyString(dict, "snapshot_disk_path")
            return .valid(
                ParsedRequest(
                    id: id,
                    command: .pauseAndSave(
                        PauseAndSaveRequest(statePath: statePath, snapshotDiskPath: snapshotDiskPath)
                    )
                )
            )
        case "resume":
            return .valid(ParsedRequest(id: id, command: .resume))
        case "restore_and_resume":
            let statePath = try requiredNonEmptyString(dict, "state_path")
            let cfg = try parseVMConfigRequest(dict)
            return .valid(
                ParsedRequest(
                    id: id,
                    command: .restoreAndResume(
                        RestoreAndResumeRequest(statePath: statePath, vmConfig: cfg)
                    )
                )
            )
        case "stop":
            var timeoutMs = 5000
            if let rawTimeout = dict["timeout_ms"], !(rawTimeout is NSNull) {
                timeoutMs = try parseInt(rawTimeout, field: "timeout_ms")
            }
            return .valid(ParsedRequest(id: id, command: .stop(StopRequest(timeoutMs: timeoutMs))))
        default:
            return .error(id: id, code: .invalidRequest, message: "unsupported op '\(op)'")
        }
    } catch let err as RunnerError {
        return .error(id: id, code: err.code, message: err.message)
    } catch {
        return .error(id: id, code: .invalidRequest, message: formatError(error))
    }
}
