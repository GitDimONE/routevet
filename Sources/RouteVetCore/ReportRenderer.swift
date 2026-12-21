import Darwin
import Foundation

public enum ReportRenderer {
    public static func shouldUseColor(
        noColorFlag: Bool,
        isTTY: Bool = isatty(STDOUT_FILENO) == 1,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Bool {
        guard !noColorFlag, isTTY else { return false }
        return environment["NO_COLOR"] == nil
    }

    public static func renderJSON(_ report: AuditReport) throws -> String {
        let safe = ReportSanitizer.sanitize(report, showIPs: !report.host.ipsMasked)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(safe)
        return String(decoding: data, as: UTF8.self)
    }

    public static func renderTerminal(_ report: AuditReport, useColor: Bool) -> String {
        let safe = ReportSanitizer.sanitize(report, showIPs: !report.host.ipsMasked)
        func paint(_ text: String, code: String) -> String {
            useColor ? "\u{001B}[\(code)m\(text)\u{001B}[0m" : text
        }
        let bold = { (s: String) in paint(s, code: "1") }
        let dim = { (s: String) in paint(s, code: "2") }

        func badge(_ verdict: Verdict) -> String {
            switch verdict {
            case .pass: return paint("[PASS]", code: "32;1")
            case .fail: return paint("[FAIL]", code: "31;1")
            case .warn: return paint("[WARN]", code: "33;1")
            case .skip: return paint("[SKIP]", code: "36;1")
            }
        }

        var lines: [String] = []
        lines.append(bold("\(safe.tool) \(safe.version) — macOS Network Boundary & Egress Audit"))

        let role = safe.host.elevated
            ? "uid=\(safe.host.euid) (root, probes as uid=\(safe.host.probeUID.map(String.init) ?? "none"))"
            : "uid=\(safe.host.uid) (unprivileged)"
        let mode: String
        if safe.wakeTest != nil {
            mode = "wake-test"
        } else if let watch = safe.watch, watch.requestedSeconds > 0 {
            mode = safe.host.offline ? "offline+watch(\(watch.requestedSeconds)s)" : "live+watch(\(watch.requestedSeconds)s)"
        } else {
            mode = safe.host.offline ? "offline+quick" : "live+quick"
        }
        let maskLabel = safe.host.ipsMasked ? "masked(/24,/48)" : "unmasked"
        lines.append(dim("Host: macOS \(safe.host.osVersion) (\(safe.host.architecture)) · \(role) · mode=\(mode) · IPs=\(maskLabel)"))
        lines.append("")

        lines.append(bold("Topology"))
        let t = safe.topology
        if let phys = t.physicalInterface {
            let ip = t.physicalIPv4 ?? "no IPv4"
            let gw = t.physicalGateway.map { " via \($0)" } ?? ""
            let scopeTag = t.hasUnscopedPhysicalIPv4Default ? "unscoped default"
                : (t.hasScopedIPv4Default ? "RTF_IFSCOPE default" : "no IPv4 default")
            lines.append("  Physical uplink : \(phys) (\(ip)\(gw)) [\(scopeTag)]")
        } else {
            lines.append("  Physical uplink : none detected")
        }
        let splitTag = t.publicIPv4SplitPrefix.map { " (split-prefix \($0))" } ?? ""
        let ownerTag = t.tunnelOwnerProcess.map { " [\($0)]" } ?? ""
        lines.append("  Public IPv4 via : \(t.publicIPv4Interface ?? "none")\(splitTag)\(ownerTag)")
        lines.append("  MagicDNS via    : \(t.magicDNSInterface ?? "none") (\(RouteVetMetadata.magicDNSIPv4))")
        lines.append("  Active services : \(t.activeVPNs.isEmpty ? "none" : t.activeVPNs.joined(separator: ", "))")
        if let conflict = t.routeConflict {
            lines.append("  Route conflict  : \(paint(conflict, code: "33"))")
        }
        if let pf = t.pfSummary, pf.inspected {
            let state = pf.enabled.map { $0 ? "enabled" : "disabled" } ?? "unknown"
            let hook = pf.filterHookState?.rawValue ?? "unknown"
            let skipped = pf.skippedInterfaces.isEmpty ? "none" : pf.skippedInterfaces.joined(separator: ", ")
            let physStates = pf.physicalStateCount.map(String.init) ?? "unknown"
            let v4 = pf.physicalBlockIPv4Present.map { $0 ? "yes" : "no" } ?? "unknown"
            let v6 = pf.physicalBlockIPv6Present.map { $0 ? "yes" : "no" } ?? "unknown"
            lines.append("  Kernel PF       : \(state) · hook=\(hook) · blockV4=\(v4) · blockV6=\(v6) · skip=\(skipped) · physStates=\(physStates)")
        }
        lines.append("")

        lines.append(bold("Checks"))
        for check in safe.checks {
            lines.append("  \(badge(check.verdict)) \(check.number). \(bold(check.title))")
            for item in check.findings {
                lines.append("         - \(item.summary)")
                if let detail = item.detail, !detail.isEmpty {
                    lines.append(dim("           \(detail)"))
                }
            }
            if let action = check.nextAction {
                lines.append(dim("         → \(action)"))
            }
        }

        if let watch = safe.watch, watch.requestedSeconds > 0 {
            lines.append("")
            lines.append(bold("Live Watch"))
            let early = watch.interruptedEarly ? " (stopped early)" : ""
            lines.append(String(format: "  Duration: %.1fs / %ds%@ · samples=%d · sampleFailures=%d · dnsChanges=%d · wakeEvents=%d · routeTransitions=%d",
                                watch.durationSeconds, watch.requestedSeconds, early,
                                watch.sampleCount, watch.socketSampleFailures,
                                watch.dnsChanges, watch.wakeEvents, watch.routeTransitions.count))
        }

        if let wake = safe.wakeTest {
            lines.append("")
            lines.append(bold("Wake Test"))
            if wake.wakeDetected {
                let routeText = wake.routeFallbackWindowMs.map { "\($0)ms" } ?? "0ms"
                let egressText = wake.egressOpenWindowMs.map { "\($0)ms" } ?? "0ms (no open TCP/443 observed)"
                let reassertText = wake.tunnelReassertedMs.map { "\($0)ms" } ?? "not observed"
                lines.append("  Observed: \(wake.observedDurationMs)ms (\(wake.sampleCount) samples) · routeFallback=\(routeText) · egressOpen=\(egressText) · tunnelReasserted=\(reassertText)")
                for event in wake.events.prefix(12) {
                    lines.append("  +\(event.elapsedMs)ms [\(event.kind)] \(event.detail)")
                }
            } else if wake.interrupted {
                lines.append("  Cancelled before a sleep/wake transition was observed.")
            } else if wake.timedOut {
                lines.append("  Timed out waiting for a sleep/wake transition.")
            }
        }

        lines.append("")
        let c = safe.counts
        lines.append(bold("Summary: \(c.pass) PASS · \(c.fail) FAIL · \(c.warn) WARN · \(c.skip) SKIP (exit \(safe.exitCode))"))
        lines.append("Zero system configuration changes were made.")
        lines.append(dim("Permanent macOS kernel PF boundary: \(RouteVetMetadata.vesperURL)"))
        return lines.joined(separator: "\n") + "\n"
    }
}
