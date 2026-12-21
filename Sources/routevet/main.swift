import Darwin
import Foundation
import RouteVetCore

public enum CLIAction: Sendable, Equatable {
    case audit(AuditOptions)
    case help
    case version
    case internalSocketProbe(kind: String, interface: String, ip: String, port: UInt16, timeoutMs: Int)
}

func usageText() -> String {
    """
    routevet \(RouteVetMetadata.version) — Read-only macOS network boundary & egress leak auditor

    Usage:
      routevet [options]

    Options:
      --quick               Instant 4-vector audit only (~5s, no live watch)
      --watch <sec>         Live enN/route/DNS watch duration (0-300, default: 30)
      --wake-test           Interactive sleep/wake post-wake loop (up to 15s post-wake)
      --wake-timeout <sec>  Max wait for sleep/wake transition (10-600, default: 180)
      --offline             Local OS forensics only (zero external packets)
      --inspect-pf          Read-only /dev/pf inspection (requires sudo; probes drop to SUDO_UID)
      --show-ips            Unmask public IPv4/IPv6 addresses in output
      --json                Emit machine-readable JSON
      --no-color            Disable ANSI colors (also honors NO_COLOR and non-TTY stdout)
      -v, --version         Print version
      -h, --help            Print this help

    Exit codes:
      0  All checks PASS (or SKIP only)
      1  One or more checks FAIL
      2  No FAIL, one or more checks WARN
      64 Invalid CLI usage

    Transparent probe targets (disabled with --offline):
      \(RouteVetMetadata.ipv4WitnessAddress):443 (\(RouteVetMetadata.witnessHost)/cdn-cgi/trace)
      [\(RouteVetMetadata.ipv6WitnessAddress)]:443 (\(RouteVetMetadata.witnessHost)/cdn-cgi/trace)
      \(RouteVetMetadata.fallbackDNSServer):53 (UDP) & :853 (TCP reachability) + physical enN scoped DNS (UDP/53)
    """
}

func parseArgs(_ args: [String]) throws -> CLIAction {
    // --internal-socket-probe must be a standalone exact 6-argument invocation.
    if args.contains("--internal-socket-probe") {
        guard args.count == 6, args[0] == "--internal-socket-probe",
              let port = UInt16(args[4]),
              let timeoutMs = Int(args[5]),
              (50...5000).contains(timeoutMs) else {
            throw NSError(domain: "routevet", code: 64, userInfo: [NSLocalizedDescriptionKey: "Invalid standalone --internal-socket-probe invocation."])
        }
        return .internalSocketProbe(
            kind: args[1],
            interface: args[2],
            ip: args[3],
            port: port,
            timeoutMs: timeoutMs
        )
    }

    var options = AuditOptions()
    var i = 0
    while i < args.count {
        let arg = args[i]
        switch arg {
        case "-h", "--help":
            return .help
        case "-v", "--version":
            return .version
        case "--quick":
            options.watchSeconds = 0
        case "--watch":
            i += 1
            guard i < args.count, let value = Int(args[i]), (0...300).contains(value) else {
                throw NSError(domain: "routevet", code: 64, userInfo: [NSLocalizedDescriptionKey: "--watch requires an integer between 0 and 300."])
            }
            options.watchSeconds = value
        case "--wake-test":
            options.wakeTest = true
        case "--wake-timeout":
            i += 1
            guard i < args.count, let value = Int(args[i]), (10...600).contains(value) else {
                throw NSError(domain: "routevet", code: 64, userInfo: [NSLocalizedDescriptionKey: "--wake-timeout requires an integer between 10 and 600."])
            }
            options.wakeTimeoutSeconds = value
        case "--offline":
            options.offline = true
        case "--inspect-pf":
            options.inspectPF = true
        case "--show-ips":
            options.showIPs = true
        case "--json":
            options.jsonOutput = true
        case "--no-color":
            options.noColor = true
        default:
            throw NSError(domain: "routevet", code: 64, userInfo: [NSLocalizedDescriptionKey: "Unknown option: \(arg)"])
        }
        i += 1
    }
    return .audit(options)
}

func runInternalSocketProbe(kind: String, interface: String, ip: String, port: UInt16, timeoutMs: Int) -> Int32 {
    guard geteuid() >= 501 else {
        print("ERROR must-run-unprivileged")
        return 64
    }
    guard RouteAudit.isPhysical(interface) || RouteAudit.isTunnel(interface) else {
        print("ERROR invalid-interface")
        return 64
    }
    guard AddressClassification.validIPv4(ip) else {
        print("ERROR invalid-ipv4")
        return 64
    }
    guard (50...5000).contains(timeoutMs) else {
        print("ERROR invalid-timeout")
        return 64
    }

    let expectedPort: UInt16
    switch kind {
    case "udp53": expectedPort = 53
    case "tcp53": expectedPort = 53
    case "tcp853": expectedPort = 853
    case "tcp443": expectedPort = 443
    default:
        print("ERROR invalid-kind")
        return 64
    }
    guard port == expectedPort else {
        print("ERROR port-mismatch")
        return 64
    }

    let outcome: DNSProbeOutcome
    if kind == "udp53" {
        outcome = DNSAudit.probeUDP53(interface: interface, server: ip, timeoutMs: timeoutMs)
    } else {
        outcome = DNSAudit.probeTCPPort(interface: interface, server: ip, port: port, timeoutMs: timeoutMs)
    }
    switch outcome {
    case .answered(let rtt, _):
        print("ANSWERED \(rtt)")
    case .connected(let rtt):
        print("CONNECTED \(rtt)")
    case .connectFailed(let reason):
        print("FAILED \(reason)")
    case .localError(let reason):
        print("ERROR \(reason)")
    case .timedOut:
        print("TIMEOUT")
    case .skipped(let reason):
        print("SKIPPED \(reason)")
    }
    return 0
}

let args = Array(CommandLine.arguments.dropFirst())
let action: CLIAction
do {
    action = try parseArgs(args)
} catch {
    FileHandle.standardError.write(Data((error.localizedDescription + "\n\n" + usageText() + "\n").utf8))
    exit(64)
}

switch action {
case .help:
    print(usageText())
    exit(0)
case .version:
    print("\(RouteVetMetadata.toolName) \(RouteVetMetadata.version)")
    exit(0)
case .internalSocketProbe(let kind, let iface, let ip, let port, let timeoutMs):
    exit(runInternalSocketProbe(kind: kind, interface: iface, ip: ip, port: port, timeoutMs: timeoutMs))
case .audit(let options):
    let stopSignal = StopSignal()
    signal(SIGINT, SIG_IGN)
    let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: DispatchQueue.global(qos: .userInteractive))
    sigintSource.setEventHandler {
        stopSignal.stop()
    }
    sigintSource.resume()

    let showProgress = !options.jsonOutput && isatty(STDERR_FILENO) == 1
    let report = AuditEngine.run(
        options: options,
        stopSignal: stopSignal,
        onStatus: showProgress ? { message in
            FileHandle.standardError.write(Data(("\r\u{001B}[2K\(message)").utf8))
        } : nil
    )
    sigintSource.cancel()
    if showProgress {
        FileHandle.standardError.write(Data("\r\u{001B}[2K".utf8))
    }

    if options.jsonOutput {
        do {
            print(try ReportRenderer.renderJSON(report))
        } catch {
            FileHandle.standardError.write(Data(("Failed to encode JSON report: \(error.localizedDescription)\n").utf8))
            exit(1)
        }
    } else {
        let useColor = ReportRenderer.shouldUseColor(noColorFlag: options.noColor)
        FileHandle.standardOutput.write(Data(ReportRenderer.renderTerminal(report, useColor: useColor).utf8))
    }
    exit(Int32(report.exitCode))
}
