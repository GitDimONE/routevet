import Darwin
import Foundation

public struct CommandResult: Sendable, Equatable {
    public let status: Int32
    public let output: String
    public let errorOutput: String
    public let truncated: Bool

    public init(status: Int32, output: String, errorOutput: String = "", truncated: Bool = false) {
        self.status = status
        self.output = output
        self.errorOutput = errorOutput
        self.truncated = truncated
    }
}

public enum RunnerError: LocalizedError, Sendable {
    case spawnFailed(path: String, code: Int32)
    case timedOut(path: String)
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .spawnFailed(let path, let code):
            return "Failed to execute \(path) (errno \(code))."
        case .timedOut(let path):
            return "\(URL(fileURLWithPath: path).lastPathComponent) timed out."
        case .ioFailed(let message):
            return message
        }
    }
}

public struct ProbeCredentials: Sendable, Equatable {
    public let uid: uid_t
    public let gid: gid_t

    public init(uid: uid_t, gid: gid_t) {
        self.uid = uid
        self.gid = gid
    }
}

public protocol CommandRunning: Sendable {
    func run(
        _ path: String,
        _ arguments: [String],
        timeout: TimeInterval,
        mergeError: Bool
    ) throws -> CommandResult

    func runAsUser(
        credentials: ProbeCredentials,
        _ path: String,
        _ arguments: [String],
        timeout: TimeInterval,
        mergeError: Bool
    ) throws -> CommandResult
}

public extension CommandRunning {
    func run(_ path: String, _ arguments: [String], timeout: TimeInterval = 4) throws -> CommandResult {
        try run(path, arguments, timeout: timeout, mergeError: false)
    }

    func output(_ path: String, _ arguments: [String], timeout: TimeInterval = 4) throws -> String {
        let result = try run(path, arguments, timeout: timeout, mergeError: false)
        guard result.status == 0, !result.truncated else {
            throw RunnerError.ioFailed(
                result.truncated
                    ? "\(URL(fileURLWithPath: path).lastPathComponent) output exceeded size limit."
                    : "\(URL(fileURLWithPath: path).lastPathComponent) exited with status \(result.status)."
            )
        }
        return result.output.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

public struct SystemCommandRunner: CommandRunning {
    public init() {}

    /// Validates that `gid` matches the user's primary GID or is a member group of `uid`.
    public static func isValidGroup(_ gid: gid_t, forUser account: passwd) -> Bool {
        if account.pw_gid == gid { return true }
        var groupCount: Int32 = 32
        var groups = [Int32](repeating: 0, count: Int(groupCount))
        let baseGID = Int32(bitPattern: account.pw_gid)
        let rc = getgrouplist(account.pw_name, baseGID, &groups, &groupCount)
        if rc == -1, groupCount > 0, groupCount <= 256 {
            groups = [Int32](repeating: 0, count: Int(groupCount))
            _ = getgrouplist(account.pw_name, baseGID, &groups, &groupCount)
        }
        guard groupCount > 0 else { return false }
        return groups.prefix(Int(groupCount)).contains(Int32(bitPattern: gid))
    }

    /// Resolves the non-root account (`uid >= 501`) used for bypass probes and read-only vendor CLI calls.
    /// When running elevated via `sudo`, probes must drop back to a validated non-root account so
    /// root-only PF transport rules cannot cause false-positive bypass reports.
    public static func resolveProbeCredentials(
        euid: uid_t = geteuid(),
        uid: uid_t = getuid(),
        gid: gid_t = getgid(),
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> ProbeCredentials? {
        if euid != 0 {
            guard euid >= 501 || euid == uid else { return nil }
            return ProbeCredentials(uid: euid, gid: gid)
        }
        if let rawUID = environment["SUDO_UID"],
           let parsedUID = uid_t(rawUID),
           parsedUID >= 501,
           let accountPtr = getpwuid(parsedUID) {
            let account = accountPtr.pointee
            let resolvedGID: gid_t
            if let rawGID = environment["SUDO_GID"],
               let parsedGID = gid_t(rawGID),
               isValidGroup(parsedGID, forUser: account) {
                resolvedGID = parsedGID
            } else {
                resolvedGID = account.pw_gid
            }
            return ProbeCredentials(uid: parsedUID, gid: resolvedGID)
        }
        var console = stat()
        if stat("/dev/console", &console) == 0,
           console.st_uid >= 501,
           let accountPtr = getpwuid(console.st_uid) {
            return ProbeCredentials(uid: console.st_uid, gid: accountPtr.pointee.pw_gid)
        }
        return nil
    }

    public func runAsUser(
        credentials: ProbeCredentials,
        _ path: String,
        _ arguments: [String],
        timeout: TimeInterval,
        mergeError: Bool
    ) throws -> CommandResult {
        guard credentials.uid >= 501 else {
            throw RunnerError.ioFailed("Refusing unprivileged execution with UID < 501.")
        }
        let currentEUID = geteuid()
        if currentEUID == credentials.uid {
            return try run(path, arguments, timeout: timeout, mergeError: mergeError)
        }
        guard currentEUID == 0 else {
            throw RunnerError.ioFailed("Credential mismatch: cannot switch from UID \(currentEUID) to \(credentials.uid).")
        }
        guard let accountPtr = getpwuid(credentials.uid),
              Self.isValidGroup(credentials.gid, forUser: accountPtr.pointee) else {
            throw RunnerError.ioFailed("Target probe UID/GID failed account validation.")
        }
        let dropArgs = ["-n", "-u", "#\(credentials.uid)", "-g", "#\(credentials.gid)", "-H", "--", path] + arguments
        return try run("/usr/bin/sudo", dropArgs, timeout: timeout, mergeError: mergeError)
    }

    public func run(
        _ path: String,
        _ arguments: [String],
        timeout: TimeInterval,
        mergeError: Bool
    ) throws -> CommandResult {
        let stdout = Pipe()
        let stderr = mergeError ? nil : Pipe()
        var outHandle: FileHandle? = stdout.fileHandleForReading
        var errHandle: FileHandle? = stderr?.fileHandleForReading
        let childOutput = stdout.fileHandleForWriting
        let childError = stderr?.fileHandleForWriting

        func closeHandle(_ handle: inout FileHandle?) {
            guard let current = handle else { return }
            handle = nil
            try? current.close()
        }

        defer {
            closeHandle(&outHandle)
            closeHandle(&errHandle)
            try? childOutput.close()
            try? childError?.close()
        }

        for handle in [outHandle, errHandle].compactMap({ $0 }) {
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw RunnerError.ioFailed("Could not configure command pipe.")
            }
        }

        var attributes: posix_spawnattr_t?
        var actions: posix_spawn_file_actions_t?

        func checkSpawn(_ code: Int32) throws {
            if code != 0 { throw RunnerError.spawnFailed(path: path, code: code) }
        }

        try checkSpawn(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        try checkSpawn(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT)))
        try checkSpawn(posix_spawnattr_setpgroup(&attributes, 0))

        try checkSpawn(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try checkSpawn(posix_spawn_file_actions_addchdir_np(&actions, "/"))

        var relocatedFDs: [Int32] = []
        defer { for fd in relocatedFDs { close(fd) } }

        func spawnSource(_ handle: FileHandle) throws -> Int32 {
            let fd = handle.fileDescriptor
            if fd > STDERR_FILENO { return fd }
            let relocated = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1)
            guard relocated >= 0 else { throw RunnerError.ioFailed("Could not relocate command pipe.") }
            relocatedFDs.append(relocated)
            return relocated
        }

        let outFD = try spawnSource(childOutput)
        let errFD = try childError.map(spawnSource) ?? outFD
        try checkSpawn(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0))
        try checkSpawn(posix_spawn_file_actions_adddup2(&actions, outFD, STDOUT_FILENO))
        try checkSpawn(posix_spawn_file_actions_adddup2(&actions, errFD, STDERR_FILENO))
        try checkSpawn(posix_spawn_file_actions_addclose(&actions, outFD))
        if errFD != outFD { try checkSpawn(posix_spawn_file_actions_addclose(&actions, errFD)) }

        var argv = ([path] + arguments).map { strdup($0) }
        let envVars = ["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/empty", "LC_ALL=C"]
        var envp = envVars.map { strdup($0) }
        defer {
            for ptr in argv { free(ptr) }
            for ptr in envp { free(ptr) }
        }
        guard argv.allSatisfy({ $0 != nil }), envp.allSatisfy({ $0 != nil }) else {
            throw RunnerError.ioFailed("Could not allocate command environment.")
        }
        argv.append(nil)
        envp.append(nil)

        let timeoutNs = UInt64(min(max(0.05, timeout), 300.0) * 1_000_000_000)
        let deadlineNs = DispatchTime.now().uptimeNanoseconds &+ timeoutNs
        var child: pid_t = 0
        try checkSpawn(posix_spawn(&child, path, &actions, &attributes, &argv, &envp))

        var waitStatus: Int32 = 0
        var reaped = false
        defer {
            if !reaped {
                kill(-child, SIGKILL)
                kill(child, SIGKILL)
                while waitpid(child, &waitStatus, 0) < 0 && errno == EINTR {}
            }
        }

        try childOutput.close()
        try childError?.close()
        for fd in relocatedFDs { close(fd) }
        relocatedFDs.removeAll()

        var outBytes = Data()
        var errBytes = Data()
        var outTruncated = false
        var errTruncated = false
        var buffer = [UInt8](repeating: 0, count: 8192)
        let outLimit = 4_000_000
        let errLimit = 64_000

        func drain(_ handle: inout FileHandle?, into bytes: inout Data, limit: Int, truncated: inout Bool) throws {
            guard let current = handle else { return }
            let fd = current.fileDescriptor
            while DispatchTime.now().uptimeNanoseconds < deadlineNs {
                let count = buffer.withUnsafeMutableBytes { raw in
                    Darwin.read(fd, raw.baseAddress!, raw.count)
                }
                if count > 0 {
                    if bytes.count < limit {
                        let take = min(count, limit - bytes.count)
                        bytes.append(contentsOf: buffer.prefix(take))
                        if take < count { truncated = true }
                    } else {
                        truncated = true
                    }
                } else if count == 0 {
                    closeHandle(&handle)
                    break
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    break
                } else {
                    throw RunnerError.ioFailed("Could not read command output.")
                }
            }
        }

        while outHandle != nil || errHandle != nil {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadlineNs else { throw RunnerError.timedOut(path: path) }
            let remainingMs = Int32(min(Int64(Int32.max), Int64((deadlineNs - nowNs + 999_999) / 1_000_000)))
            var fds: [pollfd] = []
            var tags: [Int] = []
            if let h = outHandle {
                fds.append(pollfd(fd: h.fileDescriptor, events: Int16(POLLIN), revents: 0))
                tags.append(0)
            }
            if let h = errHandle {
                fds.append(pollfd(fd: h.fileDescriptor, events: Int16(POLLIN), revents: 0))
                tags.append(1)
            }
            let polled = fds.withUnsafeMutableBufferPointer { buf in
                Darwin.poll(buf.baseAddress, nfds_t(buf.count), max(1, remainingMs))
            }
            if polled < 0 {
                if errno == EINTR { continue }
                throw RunnerError.ioFailed("Could not poll command pipes.")
            }
            if polled == 0 { continue }
            for idx in tags.indices where fds[idx].revents != 0 {
                if tags[idx] == 0 {
                    try drain(&outHandle, into: &outBytes, limit: outLimit, truncated: &outTruncated)
                } else {
                    try drain(&errHandle, into: &errBytes, limit: errLimit, truncated: &errTruncated)
                }
            }
        }

        while true {
            let waited = waitpid(child, &waitStatus, WNOHANG)
            if waited == child {
                reaped = true
                break
            }
            if waited < 0 && errno != EINTR {
                if errno == ECHILD { reaped = true }
                throw RunnerError.ioFailed("Could not reap child process.")
            }
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadlineNs else { throw RunnerError.timedOut(path: path) }
            usleep(useconds_t(min(10_000, (deadlineNs - nowNs + 999) / 1_000)))
        }

        let signal = waitStatus & 0x7f
        let exitCode: Int32 = signal == 0 ? (waitStatus >> 8) & 0xff : (128 + signal)
        return CommandResult(
            status: exitCode,
            output: String(decoding: outBytes, as: UTF8.self),
            errorOutput: String(decoding: errBytes, as: UTF8.self),
            truncated: outTruncated || errTruncated
        )
    }
}
