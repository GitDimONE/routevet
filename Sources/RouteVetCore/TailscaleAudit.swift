import Darwin
import Foundation

public struct TailscaleStatusSnapshot: Decodable, Sendable, Equatable {
    public struct ExitNodeStatus: Decodable, Sendable, Equatable {
        public let ID: String
        public let Online: Bool?
        public let TailscaleIPs: [String]?
    }

    public struct Peer: Decodable, Sendable, Equatable {
        public let ID: String
        public let HostName: String?
        public let DNSName: String?
        public let Online: Bool?
        public let ExitNodeOption: Bool?
        public let Relay: String?
        public let CurAddr: String?
    }

    public let BackendState: String
    public let ExitNodeStatus: ExitNodeStatus?
    public let Peer: [String: Peer]?
    public let Health: [String]?
}

public struct TailscalePrefsSnapshot: Sendable, Equatable {
    public let corpDNS: Bool?
    public let exitNodeAllowLANAccess: Bool?
    public let exitNodeID: String?
    public let exitNodeIP: String?
}

public enum TailscaleAudit {
    public static func parseActiveVPNNames(in services: String) -> [String] {
        let statePattern = /^\s*\*?\s*\(([^)]+)\)\s+/
        let vendorPattern = /\bVPN \(([^)]+)\)\s*$/
        let tagPattern = /(?:^|\s)\[VPN:([^\]]+)\]\s*$/
        let stockVendors: Set<Substring> = ["io.tailscale.ipn.macsys", "io.tailscale.ipn.macos"]
        return services.components(separatedBy: .newlines).compactMap { row in
            guard let state = row.prefixMatch(of: statePattern)?.1, state != "Disconnected" else { return nil }
            let fields = row.split(separator: "\"", omittingEmptySubsequences: false)
            guard fields.count % 2 == 1 else { return "Unverified VPN" }
            let tag = fields.last?.firstMatch(of: tagPattern)?.1
            let vendor = fields.first?.firstMatch(of: vendorPattern)?.1
            let identities = [tag, vendor].compactMap { $0 }
            let stock = !identities.isEmpty && identities.allSatisfy(stockVendors.contains)
            if stock {
                return state == "Connected" ? "Tailscale" : "Tailscale (\(state))"
            }
            guard fields.count >= 3, !fields[1].isEmpty,
                  fields[1] != "Tailscale", !fields[1].hasPrefix("Tailscale (") else {
                return "Unverified VPN"
            }
            return String(fields[1])
        }
    }

    public static func activeVPNs(runner: any CommandRunning) -> [String] {
        guard let res = try? runner.run("/usr/sbin/scutil", ["--nc", "list"], timeout: 2),
              res.status == 0, !res.truncated else { return [] }
        return parseActiveVPNNames(in: res.output)
    }

    /// Strict passive safety gate: only permit read-only Tailscale CLI queries when
    /// route collection is complete, stock Tailscale is the sole active service,
    /// zero competing tunnels exist, and both lower/upper IPv4 halves match.
    public static func canSafelyQueryTailscaleCLI(topology: TopologySnapshot) -> Bool {
        guard topology.routeCollectionComplete,
              topology.activeVPNs == ["Tailscale"],
              topology.routeConflict == nil,
              topology.competingTunnelInterfaces.isEmpty,
              let magic = topology.magicDNSInterface,
              RouteAudit.isTunnel(magic),
              let pubLower = topology.publicIPv4Interface,
              let pubUpper = topology.publicIPv4UpperInterface else {
            return false
        }
        let lowerOK = pubLower == magic || pubLower == topology.physicalInterface
        let upperOK = pubUpper == magic || pubUpper == topology.physicalInterface
        return lowerOK && upperOK
    }

    public static func isTrustedRootOwnedExecutable(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == 0,
              (st.st_mode & 0o022) == 0,
              (st.st_mode & 0o111) != 0 else {
            return false
        }
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent().path
        var pst = stat()
        guard lstat(parent, &pst) == 0,
              (pst.st_mode & S_IFMT) == S_IFDIR,
              pst.st_uid == 0,
              (pst.st_mode & 0o022) == 0 else {
            return false
        }
        return true
    }

    public static func locateTailscaleCLI(
        elevated: Bool = geteuid() == 0,
        exists: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) },
        isTrusted: (String) -> Bool = isTrustedRootOwnedExecutable
    ) -> String? {
        if elevated {
            // Never execute Homebrew or user-writable paths when running elevated.
            let appCLI = RouteVetMetadata.tailscaleAppCLI
            return (exists(appCLI) && isTrusted(appCLI)) ? appCLI : nil
        }
        for path in [RouteVetMetadata.tailscaleAppCLI, "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"] {
            if exists(path) { return path }
        }
        return nil
    }

    public static func parsePrefs(_ data: Data) -> TailscalePrefsSnapshot? {
        guard let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        return TailscalePrefsSnapshot(
            corpDNS: dict["CorpDNS"] as? Bool,
            exitNodeAllowLANAccess: dict["ExitNodeAllowLANAccess"] as? Bool,
            exitNodeID: dict["ExitNodeID"] as? String,
            exitNodeIP: dict["ExitNodeIP"] as? String
        )
    }

    public static func inspectReadOnly(
        topology: TopologySnapshot,
        runner: any CommandRunning,
        credentials: ProbeCredentials?,
        euid: uid_t = geteuid(),
        cliPath: String? = locateTailscaleCLI()
    ) -> (status: TailscaleStatusSnapshot?, prefs: TailscalePrefsSnapshot?, note: String?) {
        guard canSafelyQueryTailscaleCLI(topology: topology) else {
            return (nil, nil, nil)
        }
        if euid == 0 && credentials == nil {
            return (nil, nil, "Skipped Tailscale CLI: refusing elevated execution without an unprivileged UID >= 501.")
        }
        guard let cliPath else {
            return (nil, nil, "Stock Tailscale service is connected, but no trusted Tailscale CLI binary was found.")
        }

        func exec(_ args: [String]) -> CommandResult? {
            if euid == 0 {
                guard let credentials else { return nil }
                return try? runner.runAsUser(credentials: credentials, cliPath, args, timeout: 3, mergeError: false)
            }
            return try? runner.run(cliPath, args, timeout: 3, mergeError: false)
        }

        guard let statusRes = exec(["status", "--json"]),
              statusRes.status == 0, !statusRes.truncated,
              let status = try? JSONDecoder().decode(TailscaleStatusSnapshot.self, from: Data(statusRes.output.utf8)) else {
            return (nil, nil, "Could not read Tailscale status --json.")
        }
        let prefsRes = exec(["debug", "prefs"])
        let prefs = prefsRes.flatMap { ($0.status == 0 && !$0.truncated) ? parsePrefs(Data($0.output.utf8)) : nil }
        return (status, prefs, nil)
    }

    public static func evaluateFallbackCheck(
        topology: TopologySnapshot,
        tailscaleStatus: TailscaleStatusSnapshot?,
        tailscalePrefs: TailscalePrefsSnapshot?,
        tailscaleNote: String?,
        physicalProbe: EgressProbeOutcome?,
        offline: Bool
    ) -> CheckResult {
        var findings: [EvidenceItem] = []
        let phys = topology.physicalInterface ?? "enN"

        // Affirmative PF policy evidence is required to report FAIL-CLOSED.
        let pfConfirmedClosed: Bool = {
            guard let pf = topology.pfSummary, pf.inspected, pf.enabled == true,
                  pf.physicalBlockIPv4Present == true else { return false }
            if case .reachable? = physicalProbe { return false }
            return true
        }()
        let physicalOpen: Bool = {
            if case .reachable? = physicalProbe { return true }
            if topology.pfSummary?.inspected == true, topology.pfSummary?.enabled == false { return true }
            return false
        }()

        // Case 1: Multi-tunnel conflict (passive gate prevented CLI call).
        if let conflict = topology.routeConflict {
            findings.append(EvidenceItem(severity: .warn, summary: "Multi-tunnel route conflict: \(conflict)"))
            findings.append(EvidenceItem(
                severity: .skip,
                summary: "Skipped Tailscale CLI query due to competing tunnel route (passive safety gate)"
            ))
            if physicalOpen {
                findings.append(EvidenceItem(
                    severity: .fail,
                    summary: "FAIL-OPEN: Current snapshot shows no verified kernel PF fence on \(phys); tunnel drop may fall back to \(phys)"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .fail,
                    findings: findings,
                    nextAction: "Resolve the competing tunnel and enforce a fail-closed PF boundary on \(phys)."
                )
            }
            if pfConfirmedClosed {
                findings.append(EvidenceItem(
                    severity: .pass,
                    summary: "FAIL-CLOSED: Active kernel PF boundary verified for \(phys) despite competing tunnels"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .pass,
                    findings: findings
                )
            }
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Fallback posture unconfirmed without verified kernel PF enforcement (re-run with sudo --inspect-pf)"
            ))
            return CheckResult(
                id: .tailscaleFallback,
                number: 4,
                title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                verdict: .warn,
                findings: findings
            )
        }

        // Case 2: Tailscale CLI inspected successfully.
        if let status = tailscaleStatus {
            let exitStatus = status.ExitNodeStatus
            if let exitStatus {
                let peer = status.Peer?.values.first { $0.ID == exitStatus.ID }
                let label = peer?.HostName ?? peer?.DNSName ?? exitStatus.ID
                let onlineText = (exitStatus.Online ?? peer?.Online) == true ? "online" : "offline/unknown"
                let relay = peer?.Relay.map { " relay=\($0)" } ?? ""
                findings.append(EvidenceItem(
                    severity: onlineText == "online" ? .pass : .warn,
                    summary: "Tailscale exit node: \(label) (\(onlineText)\(relay))"
                ))
            } else {
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Tailscale backend is \(status.BackendState) with no exit node selected (tailnet-only mode)"
                ))
            }

            if let health = status.Health, !health.isEmpty {
                for warning in health.prefix(3) {
                    findings.append(EvidenceItem(severity: .warn, summary: "Tailscale health: \(warning)"))
                }
            }

            var prefWarn = false
            if let prefs = tailscalePrefs {
                if prefs.corpDNS == false {
                    prefWarn = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "CorpDNS is disabled (Tailscale is not enforcing MagicDNS)"
                    ))
                } else if prefs.corpDNS == true {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "CorpDNS is enabled (MagicDNS active)"
                    ))
                }
                if prefs.exitNodeAllowLANAccess == true {
                    prefWarn = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "ExitNodeAllowLANAccess is enabled (LAN bypass path open)"
                    ))
                }
            }

            guard exitStatus != nil else {
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .skip,
                    findings: findings,
                    nextAction: "Select a Tailscale exit node to audit exit-node fallback posture."
                )
            }

            if physicalOpen {
                findings.append(EvidenceItem(
                    severity: .fail,
                    summary: "FAIL-OPEN (inferred from snapshot): no verified kernel PF boundary blocks uid >= 501 on \(phys); exit drop or daemon restart may fall back to \(phys)"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .fail,
                    findings: findings,
                    nextAction: "Arm a fail-closed kernel PF anchor that only permits root-owned Tailscale transport tuples on \(phys)."
                )
            }

            if pfConfirmedClosed {
                findings.append(EvidenceItem(
                    severity: .pass,
                    summary: "FAIL-CLOSED: Active kernel PF rule blocks outbound IPv4 on \(phys); exit drop holds traffic fenced"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: prefWarn ? .warn : .pass,
                    findings: findings
                )
            }

            findings.append(EvidenceItem(
                severity: .warn,
                summary: offline
                    ? "Offline mode could not verify whether \(phys) fails open (re-run live or with sudo --inspect-pf)"
                    : "Fallback posture unconfirmed: active kernel PF block on \(phys) was not verified (re-run with sudo --inspect-pf)"
            ))
            return CheckResult(
                id: .tailscaleFallback,
                number: 4,
                title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                verdict: .warn,
                findings: findings
            )
        }

        // Case 3: Generic non-Tailscale egress tunnel active on utunN.
        if topology.hasActiveEgressTunnel {
            let owner = topology.tunnelOwnerProcess ?? (topology.activeVPNs.isEmpty ? "unknown owner" : topology.activeVPNs.joined(separator: ", "))
            findings.append(EvidenceItem(
                severity: .pass,
                summary: "Egress tunnel active on \(topology.publicIPv4Interface ?? "utunN") (\(owner))"
            ))
            if let tailscaleNote {
                findings.append(EvidenceItem(severity: .warn, summary: tailscaleNote))
            }
            if physicalOpen {
                findings.append(EvidenceItem(
                    severity: .fail,
                    summary: "FAIL-OPEN (inferred from snapshot): tunnel drop may fall back to \(phys) because no verified PF boundary blocks uid >= 501"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .fail,
                    findings: findings,
                    nextAction: "Arm a fail-closed kernel PF anchor on \(phys) if zero-leak fallback is required."
                )
            }
            if pfConfirmedClosed {
                findings.append(EvidenceItem(
                    severity: .pass,
                    summary: "FAIL-CLOSED: Active kernel PF rule blocks outbound IPv4 on \(phys)"
                ))
                return CheckResult(
                    id: .tailscaleFallback,
                    number: 4,
                    title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                    verdict: .pass,
                    findings: findings
                )
            }
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Fallback posture unconfirmed without verified kernel PF enforcement (re-run with sudo --inspect-pf)"
            ))
            return CheckResult(
                id: .tailscaleFallback,
                number: 4,
                title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                verdict: .warn,
                findings: findings
            )
        }

        // Case 4: Tailnet-only overlay (MagicDNS on utun, public IPv4 on physical enN).
        if topology.hasTailnetOverlayOnly {
            findings.append(EvidenceItem(
                severity: .skip,
                summary: "Tailnet overlay active on \(topology.magicDNSInterface ?? "utunN") with no exit-node default route (public IPv4 uses \(topology.publicIPv4Interface ?? phys))"
            ))
            if let tailscaleNote {
                findings.append(EvidenceItem(severity: .warn, summary: tailscaleNote))
            }
            return CheckResult(
                id: .tailscaleFallback,
                number: 4,
                title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                verdict: .skip,
                findings: findings,
                nextAction: "Select an exit node if you want to audit default-egress fallback."
            )
        }

        // Case 5: Connected VPN service registered in scutil without any utun route.
        if topology.hasConnectedServiceWithoutTunnelRoute {
            let names = topology.activeVPNs.joined(separator: ", ")
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Service(s) [\(names)] report connected in scutil, but neither public IPv4 nor MagicDNS routes via a utunN interface (current: \(topology.publicIPv4Interface ?? "none"))"
            ))
            if topology.pfSummary?.enabled == false {
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Kernel PF is disabled; traffic leaves \(phys) without a boundary"
                ))
            }
            return CheckResult(
                id: .tailscaleFallback,
                number: 4,
                title: "Tailscale Exit-Node & Tunnel Fallback Posture",
                verdict: .warn,
                findings: findings,
                nextAction: "Activate a Tailscale exit node or tunnel route and re-run routevet."
            )
        }

        // Case 6: No active tunnel.
        findings.append(EvidenceItem(
            severity: .skip,
            summary: "No active Tailscale exit node or utun egress tunnel detected"
        ))
        return CheckResult(
            id: .tailscaleFallback,
            number: 4,
            title: "Tailscale Exit-Node & Tunnel Fallback Posture",
            verdict: .skip,
            findings: findings,
            nextAction: "Connect a Tailscale exit node or utun egress tunnel and re-run routevet."
        )
    }
}
