import Foundation
import XCTest
@testable import RouteVetCore

private final class RecordingCommandRunner: CommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls: [(String, [String])] = []

    var calls: [(String, [String])] { lock.withLock { _calls } }

    func run(_ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
        lock.withLock { _calls.append((path, arguments)) }
        return CommandResult(status: 0, output: "")
    }

    func runAsUser(credentials: ProbeCredentials, _ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
        try run(path, arguments, timeout: timeout, mergeError: mergeError)
    }
}

final class NonMutationInvariantTests: XCTestCase {
    func testSourcesContainZeroMutatingCommands() throws {
        let testFile = URL(fileURLWithPath: #filePath)
        let packageRoot = testFile.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let sourcesDir = packageRoot.appendingPathComponent("Sources")

        let forbiddenLinePatterns: [(name: String, regex: String, allowedFiles: Set<String>)] = [
            ("networksetup", #"\bnetworksetup\b"#, []),
            ("scutil-write", #"scutil.*--set\b"#, []),
            ("pmset-write", #"pmset.*["']-[abcu]\b"#, []),
            ("pfctl-mutate", #"pfctl.*["']-(?:f|e|E|d|X|k|T|F)\b"#, []),
            ("route-mutate", #"/sbin/route.*["'](?:add|delete|change|flush)["']"#, []),
            ("tailscale-mutate", #"(?:tailscale|Tailscale).*["'](?:set|up|down|logout)["']"#, []),
            ("signal-kill", #"\bkill\("#, ["ProcessRunner.swift"]),
            ("posix-kill", #"\bposix_kill\b"#, []),
            ("disk-write", #"\.(?:write\(to:|createFile\(|removeItem\(|moveItem\()"#, []),
            ("route-verb-literal", #""(?:add|delete|change|flush)""#, []),
            ("tailscale-verb-literal", #""(?:set|up|down|logout)""#, []),
            ("pfctl-flag-literal", #""-(?:e|E|d|X|k|T|F)""#, []),
        ]

        let fm = FileManager.default
        let enumerator = fm.enumerator(at: sourcesDir, includingPropertiesForKeys: nil)
        var scannedFiles = 0
        var violations: [String] = []

        while let url = enumerator?.nextObject() as? URL {
            guard url.pathExtension == "swift" else { continue }
            scannedFiles += 1
            let content = try String(contentsOf: url, encoding: .utf8)
            for (lineIndex, line) in content.components(separatedBy: .newlines).enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("//") { continue }
                for rule in forbiddenLinePatterns where !rule.allowedFiles.contains(url.lastPathComponent) {
                    if trimmed.range(of: rule.regex, options: .regularExpression) != nil {
                        violations.append("\(url.lastPathComponent):\(lineIndex + 1) [\(rule.name)]: \(trimmed)")
                    }
                }
            }
        }

        XCTAssertGreaterThan(scannedFiles, 8)
        XCTAssertTrue(violations.isEmpty, "Found forbidden mutating token(s):\n" + violations.joined(separator: "\n"))
    }

    func testRecordedAuditExecutionMatchesStrictReadOnlyAllowlist() {
        let allowedCalls: Set<String> = [
            "/usr/sbin/scutil --nc list",
            "/usr/sbin/scutil --dns",
            "/usr/sbin/netstat -rn -f inet",
            "/usr/sbin/netstat -rn -f inet6",
            "/usr/sbin/netstat -anvl -p tcp",
            "/usr/sbin/netstat -anvl -p udp",
            "/usr/bin/pmset -g",
            "/usr/sbin/sysctl -n kern.waketime",
            "/sbin/pfctl -s info",
            "/sbin/pfctl -sr",
            "/sbin/pfctl -s Interfaces -v",
            "/sbin/pfctl -ss",
            "/sbin/pfctl -sA",
            "/sbin/pfctl -a com.apple -sA",
        ]
        let runner = RecordingCommandRunner()
        _ = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, offline: true, inspectPF: true),
            runner: runner,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 0,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        XCTAssertFalse(runner.calls.isEmpty)
        for (path, args) in runner.calls {
            let cmd = ([path] + args).joined(separator: " ")
            let isAllowedIfconfig = cmd == "/sbin/ifconfig -l"
                || cmd.wholeMatch(of: /^\/sbin\/ifconfig (?:-v )?(?:en|utun)[0-9]{1,6}$/) != nil
            let ok = allowedCalls.contains(cmd)
                || cmd.hasPrefix("/sbin/route -n get ")
                || isAllowedIfconfig
            XCTAssertTrue(ok, "Unexpected command executed during read-only audit: \(cmd)")
        }
    }
}
