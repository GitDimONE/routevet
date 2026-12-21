import Foundation

public enum EgressProbeOutcome: Sendable, Equatable {
    case reachable(ip: String, rttMs: Int)
    case connectFailed(curlExit: Int32)
    case timedOut(curlExit: Int32)
    case interfaceUnavailable(curlExit: Int32)
    case skipped(reason: String)
    case error(String)
}

public struct SocketEntry: Sendable, Equatable, Hashable {
    public let proto: String
    public let localIP: String
    public let localPort: UInt16
    public let foreignIP: String
    public let foreignPort: UInt16
    public let state: String
    public let rxBytes: UInt64
    public let txBytes: UInt64
    public let processName: String
    public let pid: Int

    public var key: String {
        "\(proto)|\(localIP):\(localPort)|\(foreignIP):\(foreignPort)|\(pid)"
    }
}

public struct SocketSnapshotResult: Sendable, Equatable {
    public let entries: [SocketEntry]
    public let failed: Bool
    public let truncated: Bool

    public init(entries: [SocketEntry], failed: Bool = false, truncated: Bool = false) {
        self.entries = entries
        self.failed = failed
        self.truncated = truncated
    }
}

public protocol ProbeRunning: Sendable {
    func probeHTTPSEgress(
        interface: String?,
        ipv6: Bool,
        credentials: ProbeCredentials?
    ) -> EgressProbeOutcome

    func probeDNS(
        transport: String,
        interface: String,
        server: String,
        port: UInt16,
        timeoutMs: Int,
        credentials: ProbeCredentials?
    ) -> DNSProbeOutcome

    func probeFastTCP(
        interface: String,
        hostIPv4: String,
        port: UInt16,
        timeoutMs: Int,
        credentials: ProbeCredentials?
    ) -> DNSProbeOutcome
}

public struct SystemProbeRunner: ProbeRunning {
    private let runner: any CommandRunning
    private let executablePath: String?

    public init(runner: any CommandRunning = SystemCommandRunner(), executablePath: String? = CommandLine.arguments.first) {
        self.runner = runner
        self.executablePath = executablePath
    }

    public func probeHTTPSEgress(
        interface: String?,
        ipv6: Bool,
        credentials: ProbeCredentials?
    ) -> EgressProbeOutcome {
        if geteuid() == 0 && credentials == nil {
            return .skipped(reason: "no unprivileged UID >= 501 available to drop root privileges")
        }
        let targetIP = ipv6 ? RouteVetMetadata.ipv6WitnessAddress : RouteVetMetadata.ipv4WitnessAddress
        let familyFlag = ipv6 ? "-6" : "-4"
        let nonce = UUID().uuidString.lowercased()
        var args = [
            "--disable", "--noproxy", "*", "--proto", "=https", familyFlag,
        ]
        if let interface {
            args += ["--interface", "if!\(interface)"]
        }
        args += [
            "--silent", "--fail",
            "--connect-timeout", "2.5",
            "--max-time", "3.5",
            "--max-filesize", "8192",
            "--resolve", "\(RouteVetMetadata.witnessHost):443:\(targetIP)",
            "https://\(RouteVetMetadata.witnessHost)/cdn-cgi/trace?routevet=\(nonce)",
        ]
        let startNs = DispatchTime.now().uptimeNanoseconds
        let result: CommandResult
        do {
            if let creds = credentials, geteuid() == 0 {
                result = try runner.runAsUser(credentials: creds, "/usr/bin/curl", args, timeout: 4.5, mergeError: false)
            } else {
                result = try runner.run("/usr/bin/curl", args, timeout: 4.5, mergeError: false)
            }
        } catch {
            return .error(error.localizedDescription)
        }
        let rttMs = Int((DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000)
        if result.status == 0 {
            if let ip = result.output
                .split(whereSeparator: \.isNewline)
                .first(where: { $0.hasPrefix("ip=") })
                .map({ String($0.dropFirst(3)).trimmingCharacters(in: .whitespacesAndNewlines) }),
               !ip.isEmpty {
                return .reachable(ip: ip, rttMs: rttMs)
            }
            return .error("witness response did not contain ip=")
        }
        if result.status == 45 {
            return .interfaceUnavailable(curlExit: result.status)
        }
        if result.status == 7 {
            return .connectFailed(curlExit: result.status)
        }
        if result.status == 28 {
            return .timedOut(curlExit: result.status)
        }
        return .error("curl exited with status \(result.status)")
    }

    public func probeDNS(
        transport: String,
        interface: String,
        server: String,
        port: UInt16,
        timeoutMs: Int,
        credentials: ProbeCredentials?
    ) -> DNSProbeOutcome {
        let bounded = min(max(50, timeoutMs), 5000)
        if geteuid() == 0 {
            guard let credentials else {
                return .skipped(reason: "no unprivileged UID >= 501 available to drop root privileges")
            }
            let kind = transport.lowercased().hasPrefix("udp") ? "udp53" : (port == 853 ? "tcp853" : "tcp53")
            return runDroppedSocketProbe(
                credentials: credentials,
                kind: kind,
                interface: interface,
                server: server,
                port: port,
                timeoutMs: bounded
            )
        }
        if transport.lowercased().hasPrefix("udp") {
            return DNSAudit.probeUDP53(interface: interface, server: server, timeoutMs: bounded)
        }
        return DNSAudit.probeTCPPort(interface: interface, server: server, port: port, timeoutMs: bounded)
    }

    public func probeFastTCP(
        interface: String,
        hostIPv4: String,
        port: UInt16,
        timeoutMs: Int,
        credentials: ProbeCredentials?
    ) -> DNSProbeOutcome {
        let bounded = min(max(50, timeoutMs), 5000)
        if geteuid() == 0 {
            guard let credentials else {
                return .skipped(reason: "no unprivileged UID >= 501 available to drop root privileges")
            }
            return runDroppedSocketProbe(
                credentials: credentials,
                kind: "tcp443",
                interface: interface,
                server: hostIPv4,
                port: port,
                timeoutMs: bounded
            )
        }
        return DNSAudit.probeTCPPort(interface: interface, server: hostIPv4, port: port, timeoutMs: bounded)
    }

    private func runDroppedSocketProbe(
        credentials: ProbeCredentials,
        kind: String,
        interface: String,
        server: String,
        port: UInt16,
        timeoutMs: Int
    ) -> DNSProbeOutcome {
        guard let exe = executablePath, FileManager.default.isExecutableFile(atPath: exe) else {
            return .skipped(reason: "cannot locate executable for unprivileged socket probe drop")
        }
        let absExe = URL(fileURLWithPath: exe).standardizedFileURL.path
        let args = ["--internal-socket-probe", kind, interface, server, String(port), String(timeoutMs)]
        do {
            let res = try runner.runAsUser(
                credentials: credentials,
                absExe,
                args,
                timeout: max(2.0, Double(timeoutMs) / 1000.0 + 1.5),
                mergeError: false
            )
            let line = res.output.trimmingCharacters(in: .whitespacesAndNewlines)
            if res.status != 0 {
                return .localError(reason: "subprobe exited \(res.status): \(line)")
            }
            if line.hasPrefix("ANSWERED "), let rtt = Int(line.split(separator: " ")[1]) {
                return .answered(rttMs: rtt, rcode: 0)
            }
            if line.hasPrefix("CONNECTED "), let rtt = Int(line.split(separator: " ")[1]) {
                return .connected(rttMs: rtt)
            }
            if line.hasPrefix("FAILED ") {
                return .connectFailed(reason: String(line.dropFirst("FAILED ".count)))
            }
            if line == "TIMEOUT" {
                return .timedOut
            }
            if line.hasPrefix("SKIPPED ") {
                return .skipped(reason: String(line.dropFirst("SKIPPED ".count)))
            }
            if line.hasPrefix("ERROR ") {
                return .localError(reason: String(line.dropFirst("ERROR ".count)))
            }
            return .localError(reason: "unexpected subprobe output: \(line.isEmpty ? "empty" : line)")
        } catch {
            return .localError(reason: error.localizedDescription)
        }
    }
}

public enum BypassProbes {
    private static let tunnelTransportPrefixes: [String] = [
        "io.tailscale.ipn",
        "tailscale",
        "tailscaled",
        "wireguard-go",
        "amneziawg-go",
        "mullvad-daemon",
        "openvpn",
        "sing-box",
        "xray",
        "clash",
        "mihomo",
    ]

    public static func isTunnelTransportProcess(_ name: String) -> Bool {
        let lower = name.lowercased()
        return tunnelTransportPrefixes.contains { lower.hasPrefix($0) }
    }

    public static func parseEndpoint(_ raw: String) -> (ip: String, port: UInt16)? {
        if raw == "*.*" || raw == "*" { return nil }
        guard let dot = raw.lastIndex(of: "."),
              let port = UInt16(raw[raw.index(after: dot)...]) else { return nil }
        let ip = String(raw[..<dot])
        guard !ip.isEmpty, ip != "*" else { return nil }
        return (AddressClassification.canonicalIP(ip), port)
    }

    private static func isTCPStateToken(_ token: String) -> Bool {
        let known: Set<String> = [
            "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED",
            "CLOSE_WAIT", "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT",
        ]
        return known.contains(token)
    }

    private static func parseProcessColumns(fields: [String], startIndex: Int) -> (name: String, pid: Int)? {
        guard startIndex < fields.count else { return nil }
        for idx in startIndex..<fields.count {
            let tok = fields[idx]
            if let colon = tok.lastIndex(of: ":"),
               let pid = Int(tok[tok.index(after: colon)...]),
               pid >= 0 {
                let prefixTokens = fields[startIndex..<idx] + [String(tok[..<colon])]
                let name = prefixTokens.filter { !$0.isEmpty }.joined(separator: " ")
                return (name.isEmpty ? "unknown" : name, pid)
            }
        }
        return nil
    }

    /// Parses Darwin `netstat -anvl -p tcp/udp` rows, handling full IPv6 addresses
    /// and multi-word process names containing spaces (e.g. `T3 Code (Nightly:44217`).
    public static func parseNetstatSockets(_ text: String, protocolKind: String) -> [SocketEntry] {
        let isTCP = protocolKind.lowercased() == "tcp"
        var entries: [SocketEntry] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 9 else { continue }
            let proto = fields[0]
            guard proto == "tcp4" || proto == "tcp6" || proto == "udp4" || proto == "udp6" else { continue }
            guard let local = parseEndpoint(fields[3]),
                  let foreign = parseEndpoint(fields[4]) else { continue }

            let state: String
            let rxIdx: Int
            let txIdx: Int
            let procStart: Int
            if isTCP && isTCPStateToken(fields[5]) {
                guard fields.count >= 11 else { continue }
                state = fields[5]
                rxIdx = 6
                txIdx = 7
                procStart = 10
            } else {
                guard fields.count >= 10 else { continue }
                state = isTCP ? "UNKNOWN" : "UDP"
                rxIdx = 5
                txIdx = 6
                procStart = 9
            }

            guard let rx = UInt64(fields[rxIdx]),
                  let tx = UInt64(fields[txIdx]),
                  let proc = parseProcessColumns(fields: fields, startIndex: procStart) else { continue }

            entries.append(SocketEntry(
                proto: proto,
                localIP: local.ip,
                localPort: local.port,
                foreignIP: foreign.ip,
                foreignPort: foreign.port,
                state: state,
                rxBytes: rx,
                txBytes: tx,
                processName: proc.name,
                pid: proc.pid
            ))
        }
        return entries
    }

    public static func snapshotSockets(runner: any CommandRunning) -> SocketSnapshotResult {
        let tcpRes = try? runner.run("/usr/sbin/netstat", ["-anvl", "-p", "tcp"], timeout: 2)
        let udpRes = try? runner.run("/usr/sbin/netstat", ["-anvl", "-p", "udp"], timeout: 2)
        let failed = (tcpRes?.status != 0) || (udpRes?.status != 0)
        let truncated = (tcpRes?.truncated == true) || (udpRes?.truncated == true)
        let tcpEntries = (tcpRes?.status == 0) ? parseNetstatSockets(tcpRes?.output ?? "", protocolKind: "tcp") : []
        let udpEntries = (udpRes?.status == 0) ? parseNetstatSockets(udpRes?.output ?? "", protocolKind: "udp") : []
        return SocketSnapshotResult(entries: tcpEntries + udpEntries, failed: failed, truncated: truncated)
    }

    public static func physicalMDNSSockets(in sockets: [SocketEntry], physicalIPs: Set<String>) -> [SocketEntry] {
        let canonicalPhys = Set(physicalIPs.map(AddressClassification.canonicalIP))
        return sockets.filter { sock in
            sock.processName.lowercased().hasPrefix("mdnsresponder")
                && sock.foreignPort != 5353
                && canonicalPhys.contains(AddressClassification.canonicalIP(sock.localIP))
                && AddressClassification.isPublicIP(sock.foreignIP)
        }
    }

    public static func diffPhysicalLeaks(
        baseline: [SocketEntry],
        current: [SocketEntry],
        physicalIPs: Set<String>,
        interfaceByAddress: [String: String] = [:],
        showIPs: Bool
    ) -> [SocketLeakSample] {
        let canonicalPhys = Set(physicalIPs.map(AddressClassification.canonicalIP))
        var baseByKey: [String: UInt64] = [:]
        for entry in baseline {
            baseByKey[entry.key] = max(baseByKey[entry.key] ?? 0, entry.txBytes)
        }
        var currByKey: [String: SocketEntry] = [:]
        for entry in current {
            if let existing = currByKey[entry.key] {
                if entry.txBytes > existing.txBytes { currByKey[entry.key] = entry }
            } else {
                currByKey[entry.key] = entry
            }
        }
        var leaks: [SocketLeakSample] = []
        for entry in currByKey.values {
            let canonicalLocal = AddressClassification.canonicalIP(entry.localIP)
            guard canonicalPhys.contains(canonicalLocal),
                  AddressClassification.isPublicIP(entry.foreignIP) else { continue }
            let prevTx = baseByKey[entry.key] ?? 0
            guard entry.txBytes > prevTx else { continue }
            let delta = entry.txBytes - prevTx
            leaks.append(SocketLeakSample(
                proto: entry.proto,
                processName: entry.processName,
                pid: entry.pid,
                localAddress: entry.localIP,
                localInterface: interfaceByAddress[canonicalLocal],
                foreignAddress: AddressClassification.maskIP(entry.foreignIP, showFull: showIPs),
                foreignPort: entry.foreignPort,
                deltaTxBytes: delta,
                isTunnelTransport: isTunnelTransportProcess(entry.processName)
            ))
        }
        return leaks.sorted {
            if $0.isTunnelTransport != $1.isTunnelTransport { return !$0.isTunnelTransport }
            if $0.deltaTxBytes != $1.deltaTxBytes { return $0.deltaTxBytes > $1.deltaTxBytes }
            return $0.processName < $1.processName
        }
    }

    public static func evaluatePhysicalCheck(
        topology: TopologySnapshot,
        pmset: PmsetSettings,
        wakeTimeRaw: String?,
        tunnelProbe: EgressProbeOutcome?,
        physicalProbe: EgressProbeOutcome?,
        watch: WatchSummary?,
        wakeTest: WakeTestResult? = nil,
        offline: Bool,
        showIPs: Bool
    ) -> CheckResult {
        var findings: [EvidenceItem] = []
        var hasFailure = false
        var hasWarning = false
        let phys = topology.physicalInterface ?? "enN"
        let pfConfirmsIPv4Block = topology.pfSummary?.enabled == true && topology.pfSummary?.physicalBlockIPv4Present == true

        if topology.hasActiveEgressTunnel {
            if let split = topology.publicIPv4SplitPrefix {
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Split-prefix route (\(split) on \(topology.publicIPv4Interface ?? "utun")) sits over \(phys) default route"
                ))
                hasWarning = true
            }
            if topology.hasScopedIPv4Default || topology.hasUnscopedPhysicalIPv4Default {
                let kind = topology.hasUnscopedPhysicalIPv4Default ? "unscoped default" : "RTF_IFSCOPE default"
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Surviving physical route (\(kind)) remains present on \(phys)"
                ))
                hasWarning = true
            }
        } else if topology.hasTailnetOverlayOnly {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Tailnet overlay active on \(topology.magicDNSInterface ?? "utun") (MagicDNS only); public IPv4 routes normally via \(topology.publicIPv4Interface ?? phys)"
            ))
            hasWarning = true
        }

        if let tunnelProbe, case .reachable(let ip, let rttMs) = tunnelProbe {
            findings.append(EvidenceItem(
                severity: .pass,
                summary: "Tunnel witness via if!\(topology.publicIPv4Interface ?? "utun") reached \(RouteVetMetadata.ipv4WitnessAddress):443 (\(AddressClassification.maskIP(ip, showFull: showIPs)), \(rttMs)ms)"
            ))
        }

        if let physicalProbe {
            switch physicalProbe {
            case .reachable(let ip, let rttMs):
                let masked = AddressClassification.maskIP(ip, showFull: showIPs)
                if topology.hasActiveEgressTunnel {
                    hasFailure = true
                    findings.append(EvidenceItem(
                        severity: .fail,
                        summary: "Unprivileged probe bound to if!\(phys) reached \(RouteVetMetadata.ipv4WitnessAddress):443 (\(masked), \(rttMs)ms) while egress tunnel was active"
                    ))
                } else {
                    hasWarning = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Direct egress on \(phys) is reachable (\(masked), \(rttMs)ms); no active egress tunnel detected"
                    ))
                }
            case .connectFailed(let exitCode):
                if pfConfirmsIPv4Block {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "Unprivileged probe bound to if!\(phys) failed to connect under verified PF boundary (curl exit \(exitCode))"
                    ))
                } else {
                    hasWarning = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Unprivileged probe bound to if!\(phys) failed to connect (curl exit \(exitCode); does not prove a PF block without sudo --inspect-pf)"
                    ))
                }
            case .timedOut(let exitCode):
                if pfConfirmsIPv4Block {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "Unprivileged probe bound to if!\(phys) timed out under verified PF boundary (curl exit \(exitCode))"
                    ))
                } else {
                    hasWarning = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Unprivileged probe bound to if!\(phys) timed out (curl exit \(exitCode); timeout alone does not prove a PF block without sudo --inspect-pf)"
                    ))
                }
            case .interfaceUnavailable(let exitCode):
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Physical interface \(phys) could not be bound (curl exit \(exitCode))"
                ))
                hasWarning = true
            case .skipped(let reason):
                findings.append(EvidenceItem(
                    severity: .skip,
                    summary: "Physical egress probe skipped (\(reason))"
                ))
            case .error(let msg):
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Physical egress probe inconclusive: \(msg)"
                ))
                hasWarning = true
            }
        } else if offline {
            hasWarning = true
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Offline mode skipped active if!\(phys) direct egress probe"
            ))
        }

        if let pf = topology.pfSummary, pf.inspected {
            let stateText = pf.enabled.map { $0 ? "enabled" : "disabled" } ?? "unknown"
            let hookText = pf.filterHookState?.rawValue ?? "unknown"
            let skippedText = pf.skippedInterfaces.isEmpty ? "none" : pf.skippedInterfaces.joined(separator: ", ")
            let statesCount = pf.physicalStateCount.map(String.init) ?? "unknown"
            let v4Text = pf.physicalBlockIPv4Present.map { $0 ? "yes" : "no" } ?? "unknown"
            let v6Text = pf.physicalBlockIPv6Present.map { $0 ? "yes" : "no" } ?? "unknown"
            let physSkipped = topology.physicalInterface.map { pf.skippedInterfaces.contains($0) } == true
            let pfSeverity: Verdict
            if pf.enabled == nil || !pf.rulesReadSucceeded {
                hasWarning = true
                pfSeverity = .warn
            } else if pf.enabled == false || physSkipped || pf.physicalBlockIPv4Present == false {
                if topology.hasActiveEgressTunnel {
                    hasFailure = true
                    pfSeverity = .fail
                } else {
                    hasWarning = true
                    pfSeverity = .warn
                }
            } else {
                pfSeverity = .pass
            }
            findings.append(EvidenceItem(
                severity: pfSeverity,
                summary: "Kernel PF: \(stateText) · hook=\(hookText) · blockV4=\(v4Text) · blockV6=\(v6Text) · skip=\(skippedText) · physicalStates=\(statesCount)"
            ))
        }

        if !pmset.riskFlags.isEmpty {
            let summary = pmset.riskFlags.joined(separator: ", ")
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Sleep/wake networking flags active (\(summary)) may permit dark-wake traffic on \(phys)"
            ))
            hasWarning = true
        }
        if let wakeTimeRaw, !wakeTimeRaw.isEmpty {
            findings.append(EvidenceItem(
                severity: .pass,
                summary: "Last recorded wake: \(wakeTimeRaw)"
            ))
        }

        var affectedInterfaces: [String] = []
        var hasUnattributedLeak = false
        func recordAffected(_ iface: String?) {
            if let iface, !iface.isEmpty {
                if !affectedInterfaces.contains(iface) { affectedInterfaces.append(iface) }
            } else {
                hasUnattributedLeak = true
            }
        }
        if let physicalProbe, case .reachable = physicalProbe {
            recordAffected(topology.physicalInterface)
        }
        if let pf = topology.pfSummary, pf.inspected {
            let physSkipped = topology.physicalInterface.map { pf.skippedInterfaces.contains($0) } == true
            if pf.enabled == false || physSkipped || pf.physicalBlockIPv4Present == false {
                recordAffected(topology.physicalInterface)
            }
        }

        if let watch {
            if watch.socketSampleFailures > 0 {
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Live watch had \(watch.socketSampleFailures) failed/truncated socket sample(s)"
                ))
            }
            if watch.addressRefreshFailures > 0 {
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Live watch had \(watch.addressRefreshFailures) failed interface address refresh(es)"
                ))
            }
            let watchScope = watch.observedPhysicalInterfaces.isEmpty
                ? "physical interface(s)"
                : watch.observedPhysicalInterfaces.joined(separator: ", ")
            let nonTunnelLeaks = watch.leakedSockets.filter { !$0.isTunnelTransport }
            if !nonTunnelLeaks.isEmpty && topology.hasActiveEgressTunnel {
                hasFailure = true
                for leak in nonTunnelLeaks {
                    recordAffected(leak.localInterface)
                }
                for leak in nonTunnelLeaks.prefix(5) {
                    let ifaceText = leak.localInterface ?? "a physical interface"
                    findings.append(EvidenceItem(
                        severity: .fail,
                        summary: "Watch observed \(leak.processName):\(leak.pid) socket tx +\(leak.deltaTxBytes) B with local address on \(ifaceText) to \(leak.foreignAddress):\(leak.foreignPort) (\(leak.proto))"
                    ))
                }
            } else if !nonTunnelLeaks.isEmpty {
                hasWarning = true
                var seenIfaces: [String] = []
                for leak in nonTunnelLeaks {
                    recordAffected(leak.localInterface)
                    if let iface = leak.localInterface, !seenIfaces.contains(iface) { seenIfaces.append(iface) }
                }
                let ifaceText = seenIfaces.isEmpty ? "physical interface(s)" : seenIfaces.joined(separator: ", ")
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Watch observed \(nonTunnelLeaks.count) non-tunnel socket(s) with tx activity on \(ifaceText) (no active egress tunnel)"
                ))
            } else if (watch.durationSeconds > 0 || watch.requestedSeconds > 0) && watch.completedComparisons == 0 {
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Live watch ended before completing a socket snapshot comparison"
                ))
            } else if watch.interruptedEarly && watch.completedComparisons > 0 {
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: String(format: "Live watch stopped early (%.1fs, %d comparison(s)) with 0 non-tunnel tx deltas observed on %@", watch.durationSeconds, watch.completedComparisons, watchScope)
                ))
            } else if watch.durationSeconds > 0 && watch.socketSampleFailures == 0 && watch.addressRefreshFailures == 0 && watch.completedComparisons > 0 && !watch.interruptedEarly {
                findings.append(EvidenceItem(
                    severity: .pass,
                    summary: String(format: "Live watch (%.1fs, %d samples, %d comparisons) observed 0 non-tunnel tx deltas on %@", watch.durationSeconds, watch.sampleCount, watch.completedComparisons, watchScope)
                ))
            }
            for transition in watch.routeTransitions.prefix(3) {
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Route transition during watch: \(transition)"
                ))
            }
        }

        if let wakeTest {
            if !wakeTest.wakeDetected {
                hasWarning = true
                let reason: String
                if wakeTest.interrupted {
                    reason = "Wake test was cancelled before a sleep/wake event was observed"
                } else if wakeTest.timedOut {
                    reason = "Wake test timed out before a sleep/wake event was observed"
                } else {
                    reason = "Wake test did not observe a sleep/wake event"
                }
                findings.append(EvidenceItem(severity: .warn, summary: reason))
            } else {
                let wakeScope = wakeTest.observedPhysicalInterfaces.isEmpty
                    ? "physical interface(s)"
                    : wakeTest.observedPhysicalInterfaces.joined(separator: ", ")
                let nonTunnelWakeLeaks = wakeTest.leakedSockets.filter { !$0.isTunnelTransport }
                var wakeHadIssue = false
                if wakeTest.egressOpenedAfterWake {
                    hasFailure = true
                    wakeHadIssue = true
                    if wakeTest.egressOpenedInterfaces.isEmpty {
                        hasUnattributedLeak = true
                    } else {
                        for iface in wakeTest.egressOpenedInterfaces { recordAffected(iface) }
                    }
                    let ifaceLabel = wakeTest.egressOpenedInterfaces.isEmpty
                        ? "a physical interface"
                        : wakeTest.egressOpenedInterfaces.joined(separator: ", ")
                    let windowText = wakeTest.egressOpenWindowMs.map { "\($0)ms" } ?? "observed"
                    findings.append(EvidenceItem(
                        severity: .fail,
                        summary: "Post-wake test confirmed direct IP_BOUND_IF(\(ifaceLabel)) TCP/443 connectivity (open window: \(windowText))"
                    ))
                }
                if !nonTunnelWakeLeaks.isEmpty && topology.hasActiveEgressTunnel {
                    hasFailure = true
                    wakeHadIssue = true
                    for leak in nonTunnelWakeLeaks {
                        recordAffected(leak.localInterface)
                    }
                    for leak in nonTunnelWakeLeaks.prefix(5) {
                        let ifaceText = leak.localInterface ?? "a physical interface"
                        findings.append(EvidenceItem(
                            severity: .fail,
                            summary: "Post-wake test observed \(leak.processName):\(leak.pid) socket tx +\(leak.deltaTxBytes) B with local address on \(ifaceText) to \(leak.foreignAddress):\(leak.foreignPort) (\(leak.proto))"
                        ))
                    }
                } else if !nonTunnelWakeLeaks.isEmpty {
                    hasWarning = true
                    wakeHadIssue = true
                    var seenIfaces: [String] = []
                    for leak in nonTunnelWakeLeaks {
                        recordAffected(leak.localInterface)
                        if let iface = leak.localInterface, !seenIfaces.contains(iface) { seenIfaces.append(iface) }
                    }
                    let ifaceText = seenIfaces.isEmpty ? "physical interface(s)" : seenIfaces.joined(separator: ", ")
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Post-wake test observed \(nonTunnelWakeLeaks.count) non-tunnel socket(s) with tx activity on \(ifaceText) (no active egress tunnel)"
                    ))
                }
                if let routeFallback = wakeTest.routeFallbackWindowMs {
                    hasWarning = true
                    wakeHadIssue = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Post-wake test observed physical route fallback (\(routeFallback)ms) without confirmed TCP/443 egress"
                    ))
                }
                if wakeTest.socketSampleFailures > 0
                    || wakeTest.routeSampleFailures > 0
                    || wakeTest.probeFailures > 0
                    || wakeTest.addressRefreshFailures > 0
                    || !wakeTest.unprobedPhysicalInterfaces.isEmpty
                    || wakeTest.sampleCount == 0
                    || wakeTest.completedComparisons == 0
                    || wakeTest.interrupted
                    || offline {
                    hasWarning = true
                    wakeHadIssue = true
                    let unprobedText = wakeTest.unprobedPhysicalInterfaces.isEmpty
                        ? "none"
                        : wakeTest.unprobedPhysicalInterfaces.joined(separator: ",")
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Post-wake test sampling was incomplete (samples=\(wakeTest.sampleCount), comparisons=\(wakeTest.completedComparisons), socketFailures=\(wakeTest.socketSampleFailures), routeFailures=\(wakeTest.routeSampleFailures), probeFailures=\(wakeTest.probeFailures), addrRefreshFailures=\(wakeTest.addressRefreshFailures), unprobed=\(unprobedText), interrupted=\(wakeTest.interrupted), offline=\(offline))"
                    ))
                }
                if !wakeHadIssue {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "Post-wake test (\(wakeTest.observedDurationMs)ms, \(wakeTest.sampleCount) samples, \(wakeTest.completedComparisons) comparisons) observed no direct TCP/443 egress or non-tunnel socket tx on \(wakeScope)"
                    ))
                }
            }
        }

        let targetLabel: String
        if !affectedInterfaces.isEmpty && !hasUnattributedLeak {
            targetLabel = affectedInterfaces.joined(separator: ", ")
        } else if !affectedInterfaces.isEmpty && hasUnattributedLeak {
            targetLabel = "\(affectedInterfaces.joined(separator: ", ")) and affected physical interface(s)"
        } else if hasUnattributedLeak {
            targetLabel = "affected physical interface(s)"
        } else {
            targetLabel = "physical interface(s)"
        }

        let verdict: Verdict = hasFailure ? .fail : (hasWarning ? .warn : .pass)
        let action: String? = hasFailure
            ? "Install a fail-closed PF boundary blocking uid >= 501 outbound traffic on \(targetLabel) (allowing root-only transport tuples)."
            : (hasWarning ? "Run without --offline (and with sudo --inspect-pf or --wake-test) to confirm kernel PF enforcement on \(targetLabel)." : nil)

        return CheckResult(
            id: .physicalEnBypass,
            number: 1,
            title: "Physical enN Direct Egress & Sleep/Wake Exposure",
            verdict: verdict,
            findings: findings,
            nextAction: action
        )
    }
}
