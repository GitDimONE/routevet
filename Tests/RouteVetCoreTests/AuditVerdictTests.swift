import XCTest
@testable import RouteVetCore

private final class MockCommandRunner: CommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls: [(String, [String])] = []
    private let handler: @Sendable (String, [String]) -> CommandResult

    var calls: [(String, [String])] {
        lock.withLock { _calls }
    }

    init(handler: @escaping @Sendable (String, [String]) -> CommandResult) {
        self.handler = handler
    }

    func run(_ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
        lock.withLock { _calls.append((path, arguments)) }
        return handler(path, arguments)
    }

    func runAsUser(credentials: ProbeCredentials, _ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
        try run(path, arguments, timeout: timeout, mergeError: mergeError)
    }
}

private final class MockProbeRunner: ProbeRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var _httpsCalls: [(String?, Bool)] = []
    private var _dnsCalls = 0
    let httpsHandler: @Sendable (String?, Bool) -> EgressProbeOutcome
    let dnsHandler: @Sendable (String, String, String, UInt16) -> DNSProbeOutcome

    var httpsCalls: [(String?, Bool)] { lock.withLock { _httpsCalls } }
    var totalCalls: Int { lock.withLock { _httpsCalls.count + _dnsCalls } }

    init(
        httpsHandler: @escaping @Sendable (String?, Bool) -> EgressProbeOutcome,
        dnsHandler: @escaping @Sendable (String, String, String, UInt16) -> DNSProbeOutcome
    ) {
        self.httpsHandler = httpsHandler
        self.dnsHandler = dnsHandler
    }

    func probeHTTPSEgress(interface: String?, ipv6: Bool, credentials: ProbeCredentials?) -> EgressProbeOutcome {
        lock.withLock { _httpsCalls.append((interface, ipv6)) }
        return httpsHandler(interface, ipv6)
    }

    func probeDNS(transport: String, interface: String, server: String, port: UInt16, timeoutMs: Int, credentials: ProbeCredentials?) -> DNSProbeOutcome {
        lock.withLock { _dnsCalls += 1 }
        return dnsHandler(transport, interface, server, port)
    }

    func probeFastTCP(interface: String, hostIPv4: String, port: UInt16, timeoutMs: Int, credentials: ProbeCredentials?) -> DNSProbeOutcome {
        .connectFailed(reason: "EPERM")
    }
}

final class AuditVerdictTests: XCTestCase {
    private static func standardTailscaleNC() -> String {
        """
        Available network connection services in the current set (*=enabled):
        * (Connected)      3C6B3E2B-0A95-46D5-8C7D-FF458C4EE1D5 VPN (io.tailscale.ipn.macsys) "Tailscale"                      [VPN:io.tailscale.ipn.macsys]
        """
    }

    private static func standardTailscaleStatus() -> String {
        """
        {
          "BackendState": "Running",
          "ExitNodeStatus": { "ID": "nExit1", "Online": true, "TailscaleIPs": ["100.64.0.10"] },
          "Peer": {
            "k1": { "ID": "nExit1", "HostName": "exit-fsn1", "Online": true, "ExitNodeOption": true, "Relay": "fra" }
          },
          "Health": []
        }
        """
    }

    func testUnprotectedTailscaleMacFailsAllFourVectorsAndMasksEntireReport() throws {
        let runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.1.1 UGScg en0\ndefault link#20 UCSIg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::1%en0 UGcIg en0\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: en0\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.1.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 198.51.100.12 netmask 0xffffff00\ninet 88.198.45.21 netmask 0xffffff00\ninet6 2a01:4f8:c010:1234::2 prefixlen 64\n")
            }
            if path == "/usr/sbin/scutil", args == ["--dns"] {
                return CommandResult(status: 0, output: "DNS configuration\nresolver #1\n  nameserver[0] : 100.100.100.100\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.168.1.1\n  if_index : 14 (en0)\n")
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["status", "--json"] {
                return CommandResult(status: 0, output: Self.standardTailscaleStatus())
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["debug", "prefs"] {
                return CommandResult(status: 0, output: #"{"CorpDNS": true, "ExitNodeAllowLANAccess": false}"#)
            }
            if path == "/usr/bin/pmset" {
                return CommandResult(status: 0, output: " powernap 1\n tcpkeepalive 1\n")
            }
            return CommandResult(status: 0, output: "")
        }

        let probes = MockProbeRunner(
            httpsHandler: { iface, ipv6 in
                if ipv6 { return .reachable(ip: "2a01:4f8:c010:1234::2", rttMs: 22) }
                if iface == "en0" { return .reachable(ip: "88.198.45.19", rttMs: 18) }
                return .reachable(ip: "49.12.10.22", rttMs: 35)
            },
            dnsHandler: { _, _, _, _ in .answered(rttMs: 12, rcode: 0) }
        )

        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0),
            runner: runner,
            probeRunner: probes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: RouteVetMetadata.tailscaleAppCLI
        )

        XCTAssertEqual(report.exitCode, 1)
        XCTAssertEqual(report.counts.fail, 4)
        // Distinct unscoped (nil) AND bound ("en0") IPv6 probes must have been executed.
        XCTAssertTrue(probes.httpsCalls.contains { $0.0 == nil && $0.1 == true })
        XCTAssertTrue(probes.httpsCalls.contains { $0.0 == "en0" && $0.1 == true })

        let json = try ReportRenderer.renderJSON(report)
        let text = ReportRenderer.renderTerminal(report, useColor: false)
        for rawIP in ["88.198.45.19", "88.198.45.21", "49.12.10.22", "2a01:4f8:c010:1234::2"] {
            XCTAssertFalse(json.contains(rawIP), "JSON leaked unmasked IP \(rawIP)")
            XCTAssertFalse(text.contains(rawIP), "Terminal leaked unmasked IP \(rawIP)")
        }
        XCTAssertTrue(json.contains("88.198.45.x"))
        XCTAssertTrue(json.contains("2a01:4f8:c010::x"))
        XCTAssertTrue(text.contains("Routevet made no changes to network settings."))
        XCTAssertFalse(text.contains("github.com"))
        XCTAssertTrue(report.checks[3].findings.contains { $0.summary.contains("direct probe") })
    }

    func testUpperSplitPrefixCompetingTunnelBlocksTailscaleCLI() {
        let runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) {
                return CommandResult(status: 0, output: "interface: utun12\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "0/1 link#42 UScg utun4\n128.0/1 link#43 UScg utun12\ndefault 192.168.50.1 UGScg en7\n")
            }
            if path == "/sbin/ifconfig", args == ["en7"] {
                return CommandResult(status: 0, output: "inet 192.168.50.39 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let probes = MockProbeRunner(
            httpsHandler: { _, _ in .connectFailed(curlExit: 7) },
            dnsHandler: { _, _, _, _ in .connectFailed(reason: "EPERM") }
        )
        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, offline: true),
            runner: runner,
            probeRunner: probes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en7",
            skipLibproc: true,
            tailscaleCLIPath: RouteVetMetadata.tailscaleAppCLI
        )
        XCTAssertFalse(runner.calls.contains { $0.0.lowercased().contains("tailscale") })
        XCTAssertEqual(probes.totalCalls, 0)
        XCTAssertEqual(report.topology.competingTunnelInterfaces, ["utun12"])
        XCTAssertNotNil(report.topology.routeConflict)
    }

    func testElevatedWithoutCredentialsMakesZeroTailscaleCLICalls() {
        let runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default link#20 UCSg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "route: writing to routing socket: not in table\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let probes = MockProbeRunner(
            httpsHandler: { _, _ in .skipped(reason: "no creds") },
            dnsHandler: { _, _, _, _ in .skipped(reason: "no creds") }
        )
        _ = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0),
            runner: runner,
            probeRunner: probes,
            credentials: nil,
            uid: 0,
            euid: 0,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: RouteVetMetadata.tailscaleAppCLI
        )
        XCTAssertFalse(runner.calls.contains { $0.0.lowercased().contains("tailscale") })
    }

    func testEmptyComAppleAnchorDoesNotClaimFailClosed() {
        let runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default link#20 UCSg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "route: writing to routing socket: not in table\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/usr/sbin/scutil", args == ["--dns"] {
                return CommandResult(status: 0, output: "DNS configuration\nresolver #1\n  nameserver[0] : 100.100.100.100\n")
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["status", "--json"] {
                return CommandResult(status: 0, output: Self.standardTailscaleStatus())
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["debug", "prefs"] {
                return CommandResult(status: 0, output: #"{"CorpDNS": true, "ExitNodeAllowLANAccess": false}"#)
            }
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-sA"] {
                return CommandResult(status: 0, output: "  com.apple\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let probes = MockProbeRunner(
            httpsHandler: { _, _ in .timedOut(curlExit: 28) },
            dnsHandler: { _, _, _, _ in .timedOut }
        )
        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, inspectPF: true),
            runner: runner,
            probeRunner: probes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 0,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: RouteVetMetadata.tailscaleAppCLI
        )
        XCTAssertEqual(report.topology.pfSummary?.physicalBlockIPv4Present, false)
        XCTAssertEqual(report.checks[3].verdict, .warn)
        XCTAssertFalse(report.checks[3].findings.map(\.summary).joined().contains("PF currently blocks"))
        XCTAssertNotEqual(report.checks[0].verdict, .pass)
        XCTAssertNotEqual(report.checks[2].verdict, .pass)
    }

    func testProtectedTailscaleMacPassesAllChecks() {
        let runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default link#20 UCSg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "route: writing to routing socket: not in table\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/usr/sbin/scutil", args == ["--dns"] {
                return CommandResult(status: 0, output: "DNS configuration\nresolver #1\n  nameserver[0] : 100.100.100.100\n")
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["status", "--json"] {
                return CommandResult(status: 0, output: Self.standardTailscaleStatus())
            }
            if path == RouteVetMetadata.tailscaleAppCLI, args == ["debug", "prefs"] {
                return CommandResult(status: 0, output: #"{"CorpDNS": true, "ExitNodeAllowLANAccess": false}"#)
            }
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-sA"] {
                return CommandResult(status: 0, output: "  com.apple\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple", "-sA"] {
                return CommandResult(status: 0, output: "  000.local.vesper.macos\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple/000.local.vesper.macos", "-sr"] {
                return CommandResult(status: 0, output: "block drop out quick inet6 all\nblock drop out quick on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }

        let probes = MockProbeRunner(
            httpsHandler: { iface, _ in
                iface == "en0" ? .connectFailed(curlExit: 7) : .reachable(ip: "49.12.10.22", rttMs: 30)
            },
            dnsHandler: { _, _, _, _ in .connectFailed(reason: "EPERM") }
        )

        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, inspectPF: true),
            runner: runner,
            probeRunner: probes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 0,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: RouteVetMetadata.tailscaleAppCLI
        )

        XCTAssertEqual(report.exitCode, 0)
        XCTAssertEqual(report.counts.pass, 4)
        XCTAssertTrue(report.checks[3].findings.contains { $0.summary.contains("IPv4 on en0. Tunnel loss was not tested.") })
        XCTAssertEqual(report.topology.pfSummary?.physicalBlockIPv4Present, true)
        XCTAssertEqual(report.topology.pfSummary?.physicalBlockIPv6Present, true)
        XCTAssertEqual(report.topology.pfSummary?.enforcingAnchors, ["com.apple/000.local.vesper.macos"])
    }

    func testWakeTestEgressAndCorporateTunnelDNSVerdicts() {
        let topology = TopologySnapshot(
            physicalInterface: "en0",
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: ["2a01:4f8:c010:1::2"],
            physicalAddressesCollected: true,
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: "utun4",
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: nil,
            ipv6WitnessInterface: nil,
            hasScopedIPv6DefaultOnPhysical: false,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil
        )
        let wake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1200,
            sampleCount: 10,
            egressOpenedAfterWake: true,
            routeFallbackWindowMs: 200,
            egressOpenWindowMs: 350,
            events: []
        )
        let check1 = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: wake,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(check1.verdict, .fail)

        // Corporate resolver routed via utun4 must NOT trigger a DNS bypass FAIL.
        let resolvers = DNSAudit.parseScutilDNS("DNS configuration\nresolver #1\n  nameserver[0] : 10.200.0.10\n")
        let check3 = DNSAudit.evaluateDNSCheck(
            topology: topology,
            resolvers: resolvers,
            resolverRoutes: ["10.200.0.10": "utun4"],
            probes: [],
            mdnsPhysicalSockets: [],
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(check3.verdict, .pass)

        // Global IPv6 assigned with no detected physical IPv6 route must NOT report "No global IPv6" PASS.
        let check2 = RouteAudit.evaluateIPv6Check(
            topology: topology,
            unscopedIPv6Probe: nil,
            physicalIPv6Probe: nil,
            offline: true,
            showIPs: false
        )
        XCTAssertEqual(check2.verdict, .warn)
        XCTAssertFalse(check2.findings.map(\.summary).joined().contains("No global IPv6"))
    }

    func testIncompleteRouteEvidenceBlocksTailscaleCLIAndNeverSubstitutesUpperInterface() {
        let missingUpperTopology = TopologySnapshot(
            physicalInterface: "en0",
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: [],
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: nil,
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: nil,
            ipv6WitnessInterface: nil,
            hasScopedIPv6DefaultOnPhysical: false,
            routeCollectionComplete: true,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil
        )
        XCTAssertNil(missingUpperTopology.publicIPv4UpperInterface)
        XCTAssertFalse(TailscaleAudit.canSafelyQueryTailscaleCLI(topology: missingUpperTopology))

        let runnerUpperFail = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default link#20 UCSg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) {
                return CommandResult(status: 1, output: "")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "route: writing to routing socket: not in table\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let topoUpperFail = RouteAudit.observeTopology(runner: runnerUpperFail, activeVPNs: ["Tailscale"], primaryInterfaceOverride: "en0", skipLibproc: true)
        XCTAssertFalse(topoUpperFail.routeCollectionComplete)
        XCTAssertNil(topoUpperFail.publicIPv4UpperInterface)
        XCTAssertFalse(TailscaleAudit.canSafelyQueryTailscaleCLI(topology: topoUpperFail))

        let runnerV6Truncated = MockCommandRunner { path, args in
            if path == "/usr/sbin/scutil", args == ["--nc", "list"] {
                return CommandResult(status: 0, output: Self.standardTailscaleNC())
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default link#20 UCSg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: en0\n", truncated: true)
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let topoV6Fail = RouteAudit.observeTopology(runner: runnerV6Truncated, activeVPNs: ["Tailscale"], primaryInterfaceOverride: "en0", skipLibproc: true)
        XCTAssertFalse(topoV6Fail.routeCollectionComplete)
        XCTAssertFalse(TailscaleAudit.canSafelyQueryTailscaleCLI(topology: topoV6Fail))
        let v6Check = RouteAudit.evaluateIPv6Check(topology: topoV6Fail, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false)
        XCTAssertEqual(v6Check.verdict, .warn)
    }

    func testUnreferencedPFAnchorIsIgnoredAndPassOrderPreventsFalseFailClosed() {
        let runner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-sA"] {
                return CommandResult(status: 0, output: "  com.apple\n  orphan.block\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple", "-sA"] {
                return CommandResult(status: 0, output: "")
            }
            if path == "/sbin/pfctl", args == ["-a", "orphan.block", "-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet all\nblock drop out quick inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let summary = PFAudit.inspect(runner: runner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(summary.physicalBlockIPv4Present, false)
        XCTAssertEqual(summary.physicalBlockIPv6Present, false)
        XCTAssertEqual(summary.enforcingAnchors, [])
        XCTAssertFalse(runner.calls.contains { $0.0 == "/sbin/pfctl" && $0.1 == ["-a", "orphan.block", "-sr"] })

        // Preceding top-level pass quick must defeat a later referenced anchor block.
        let runnerPassFirst = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "pass out quick on en0 inet all\nanchor \"com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple", "-sA"] {
                return CommandResult(status: 0, output: "  000.local.vesper.macos\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple/000.local.vesper.macos", "-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet all\nblock drop out quick inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let passFirstSummary = PFAudit.inspect(runner: runnerPassFirst, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(passFirstSummary.filterHookState, .precededByFilterRule)
        XCTAssertEqual(passFirstSummary.physicalBlockIPv4Present, false)
        XCTAssertEqual(passFirstSummary.physicalBlockIPv6Present, false)

        // Referenced non-Apple anchor with a broad block overridden by a later non-quick pass must NOT report fail-closed.
        let runnerOverridden = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"custom.fence\" all\npass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "custom.fence", "-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let overriddenSummary = PFAudit.inspect(runner: runnerOverridden, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(overriddenSummary.physicalBlockIPv4Present, false)

        // Repeated anchor invocation in exact evaluation order: later invocation's pass overrides earlier non-quick block.
        let runnerRepeated = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"shared\" all\nblock drop out on en0 inet all\nanchor \"shared\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "shared", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let repeatedSummary = PFAudit.inspect(runner: runnerRepeated, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(repeatedSummary.physicalBlockIPv4Present, false)

        // Narrowed outbound anchor: inner pass overrides earlier non-quick block; inner block alone never enforces.
        let runnerNarrowPass = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\nanchor \"narrow\" proto tcp from any to any port 443\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "narrow", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet proto tcp from any to any port = 443\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        XCTAssertEqual(
            PFAudit.inspect(runner: runnerNarrowPass, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4").physicalBlockIPv4Present,
            false
        )

        let runnerNarrowBlock = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"narrow\" proto tcp from any to any port 443\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "narrow", "-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        XCTAssertEqual(
            PFAudit.inspect(runner: runnerNarrowBlock, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4").physicalBlockIPv4Present,
            false
        )

        // Preceding non-quick block + com.apple/* containing a pass must NOT report fail-closed.
        let runnerApplePass = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\nanchor \"com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple", "-sA"] {
                return CommandResult(status: 0, output: "  100.override\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple/100.override", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet proto tcp from any to any port = 443\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        XCTAssertEqual(
            PFAudit.inspect(runner: runnerApplePass, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4").physicalBlockIPv4Present,
            false
        )
    }

    func testWakeTestSocketDeltasFailAndIncompleteSamplingNeverPasses() {
        let topology = TopologySnapshot(
            physicalInterface: "en0",
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: [],
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: "utun4",
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: nil,
            ipv6WitnessInterface: nil,
            hasScopedIPv6DefaultOnPhysical: false,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil
        )
        let socketLeakWake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 2000,
            sampleCount: 10,
            completedComparisons: 9,
            egressOpenedAfterWake: false,
            leakedSockets: [
                SocketLeakSample(
                    proto: "tcp4",
                    processName: "curl",
                    pid: 777,
                    localAddress: "192.168.1.42",
                    foreignAddress: "49.12.10.x",
                    foreignPort: 443,
                    deltaTxBytes: 512,
                    isTunnelTransport: false
                )
            ],
            socketSampleFailures: 0,
            events: []
        )
        let leakCheck = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: socketLeakWake,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(leakCheck.verdict, .fail)
        let leakReport = AuditReport(
            timestampISO8601: "2026-12-20T00:00:00Z",
            host: HostInfo(osVersion: "15.0.0", architecture: "arm64", uid: 501, euid: 501, elevated: false, probeUID: 501, ipsMasked: true, offline: false),
            topology: topology,
            checks: [leakCheck],
            wakeTest: socketLeakWake
        )
        XCTAssertEqual(leakReport.exitCode, 1)

        // Pre-wake timeout / cancellation must warn (never pass).
        for wakeCase in [
            WakeTestResult(wakeDetected: false, timedOut: true, interrupted: false, events: []),
            WakeTestResult(wakeDetected: false, timedOut: false, interrupted: true, events: []),
        ] {
            let check = BypassProbes.evaluatePhysicalCheck(
                topology: topology,
                pmset: PmsetSettings.parse(""),
                wakeTimeRaw: nil,
                tunnelProbe: nil,
                physicalProbe: nil,
                watch: nil,
                wakeTest: wakeCase,
                offline: false,
                showIPs: false
            )
            XCTAssertEqual(check.verdict, .warn)
        }

        // Route failures, probe failures, address refresh failures, 0 completed comparisons, or offline must warn.
        for incompleteWake in [
            WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 4, socketSampleFailures: 2, events: []),
            WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 4, routeSampleFailures: 1, events: []),
            WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 4, probeFailures: 1, events: []),
            WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 4, addressRefreshFailures: 1, events: []),
            WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 0, events: []),
        ] {
            let incompleteCheck = BypassProbes.evaluatePhysicalCheck(
                topology: topology,
                pmset: PmsetSettings.parse(""),
                wakeTimeRaw: nil,
                tunnelProbe: nil,
                physicalProbe: nil,
                watch: nil,
                wakeTest: incompleteWake,
                offline: false,
                showIPs: false
            )
            XCTAssertEqual(incompleteCheck.verdict, .warn)
        }
        let offlineWake = WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 2000, sampleCount: 5, completedComparisons: 4, events: [])
        XCTAssertEqual(
            BypassProbes.evaluatePhysicalCheck(
                topology: topology,
                pmset: PmsetSettings.parse(""),
                wakeTimeRaw: nil,
                tunnelProbe: nil,
                physicalProbe: nil,
                watch: nil,
                wakeTest: offlineWake,
                offline: true,
                showIPs: false
            ).verdict,
            .warn
        )

        // Watch interrupted before completing a comparison must NOT claim zero observed deltas.
        let uncomparedWatch = WatchSummary(
            durationSeconds: 0.1,
            requestedSeconds: 30,
            interruptedEarly: true,
            sampleCount: 1,
            completedComparisons: 0,
            socketSampleFailures: 0,
            addressRefreshFailures: 0,
            leakedSockets: [],
            routeTransitions: [],
            dnsChanges: 0,
            wakeEvents: 0
        )
        let uncomparedCheck = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: uncomparedWatch,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(uncomparedCheck.verdict, .warn)
        XCTAssertFalse(uncomparedCheck.findings.map(\.summary).joined().contains("observed 0 non-tunnel tx deltas"))

        // Failed baseline socket snapshot must NOT attribute historical tx bytes during runWatch.
        final class SequenceRunner: CommandRunning, @unchecked Sendable {
            private let lock = NSLock()
            private var tcpCalls = 0
            func run(_ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
                if path == "/usr/sbin/netstat", arguments == ["-anvl", "-p", "tcp"] {
                    let call: Int = lock.withLock {
                        tcpCalls += 1
                        return tcpCalls
                    }
                    if call == 1 {
                        return CommandResult(status: 1, output: "")
                    }
                    let tx = call == 2 ? 9000 : 9000
                    return CommandResult(
                        status: 0,
                        output: "tcp4 0 0 192.168.1.42.54000 49.12.10.22.443 ESTABLISHED 0 \(tx) 131072 131072 curl:888 00102\n"
                    )
                }
                if path == "/sbin/route" {
                    return CommandResult(status: 0, output: "interface: utun4\n")
                }
                return CommandResult(status: 0, output: "")
            }
            func runAsUser(credentials: ProbeCredentials, _ path: String, _ arguments: [String], timeout: TimeInterval, mergeError: Bool) throws -> CommandResult {
                try run(path, arguments, timeout: timeout, mergeError: mergeError)
            }
        }
        let watch = WakeMonitor.runWatch(
            durationSeconds: 2,
            topology: topology,
            physicalIPs: ["192.168.1.42"],
            runner: SequenceRunner(),
            stopSignal: StopSignal(),
            showIPs: false
        )
        XCTAssertEqual(watch.socketSampleFailures, 1)
        XCTAssertTrue(watch.leakedSockets.isEmpty)
        let watchCheck = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: watch,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(watchCheck.verdict, .warn)
        XCTAssertFalse(watchCheck.findings.map(\.summary).joined().contains("observed 0 non-tunnel tx deltas"))
    }

    func testPFQuickAnchorRelativePathEscapeAndDynamicWakeCancellation() {
        // Quick anchor exiting on a matching pass defeats subsequent top-level block.
        let quickAnchorRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"exceptions\" quick all\nblock drop out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "exceptions", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet proto tcp from any to any port = 443\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let quickSummary = PFAudit.inspect(runner: quickAnchorRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(quickSummary.physicalBlockIPv4Present, false)

        // Nested relative anchor resolves parent/allow (never top-level allow).
        let nestedRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\nanchor \"parent\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "parent", "-sr"] {
                return CommandResult(status: 0, output: "anchor \"allow\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "parent/allow", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let nestedSummary = PFAudit.inspect(runner: nestedRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(nestedSummary.physicalBlockIPv4Present, false)
        XCTAssertTrue(nestedRunner.calls.contains { $0.0 == "/sbin/pfctl" && $0.1 == ["-a", "parent/allow", "-sr"] })
        XCTAssertFalse(nestedRunner.calls.contains { $0.0 == "/sbin/pfctl" && $0.1 == ["-a", "allow", "-sr"] })

        // Path traversal in anchor name marks read incomplete and returns unknown (nil).
        let escapeRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet all\nanchor \"../escape\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let escapeSummary = PFAudit.inspect(runner: escapeRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertFalse(escapeSummary.rulesReadSucceeded)
        XCTAssertNil(escapeSummary.physicalBlockIPv4Present)

        // Dynamic physical interface rediscovery detects newly added en5 and prioritizes its default route.
        let dynRunner = MockCommandRunner { path, args in
            if path == "/sbin/ifconfig", args == ["-l"] {
                return CommandResult(status: 0, output: "lo0 en0 en5\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.50.1 UGScg en5\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.10 netmask 0xffffff00\n")
            }
            if path == "/sbin/ifconfig", args == ["en5"] {
                return CommandResult(status: 0, output: "inet 192.168.50.99 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let physSnap = RouteAudit.observeActivePhysicalInterfaces(
            runner: dynRunner,
            fallbackInterfaces: ["en0"],
            primaryInterfaceProvider: { nil }
        )
        XCTAssertTrue(physSnap.complete)
        XCTAssertEqual(physSnap.interfaces, ["en0", "en5"])
        XCTAssertTrue(physSnap.addresses.contains("192.168.50.99"))
        XCTAssertTrue(physSnap.ipv4Interfaces.contains("en5"))
        XCTAssertEqual(physSnap.ipv4Interfaces.first, "en5")

        let primaryOverrideSnap = RouteAudit.observeActivePhysicalInterfaces(
            runner: dynRunner,
            fallbackInterfaces: ["en0"],
            primaryInterfaceProvider: { "en0" }
        )
        XCTAssertEqual(primaryOverrideSnap.ipv4Interfaces, ["en0", "en5"])

        // Pre-wake and pre-watch cancellation in AuditEngine must remain explicit and warn (never omitted).
        let cancelled = StopSignal()
        cancelled.stop()
        let emptyRunner = MockCommandRunner { _, _ in CommandResult(status: 0, output: "") }
        let noProbes = MockProbeRunner(
            httpsHandler: { _, _ in .skipped(reason: "cancelled") },
            dnsHandler: { _, _, _, _ in .skipped(reason: "cancelled") }
        )
        let wakeCancelledReport = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, wakeTest: true, offline: true),
            runner: emptyRunner,
            probeRunner: noProbes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            stopSignal: cancelled,
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        XCTAssertEqual(wakeCancelledReport.wakeTest?.wakeDetected, false)
        XCTAssertEqual(wakeCancelledReport.wakeTest?.interrupted, true)
        XCTAssertEqual(wakeCancelledReport.checks[0].verdict, .warn)

        let watchCancelledReport = AuditEngine.run(
            options: AuditOptions(watchSeconds: 30, wakeTest: false, offline: true),
            runner: emptyRunner,
            probeRunner: noProbes,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            stopSignal: cancelled,
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        XCTAssertEqual(watchCancelledReport.watch?.interruptedEarly, true)
        XCTAssertEqual(watchCancelledReport.watch?.completedComparisons, 0)
        XCTAssertEqual(watchCancelledReport.checks[0].verdict, .warn)
    }

    func testAbsoluteComAppleRelativeNestedQuickBoundaryAndWakeAttribution() {
        // Absolute /com.apple/* must still expand and honor overriding passes.
        let absAppleRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\nanchor \"/com.apple/*\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple", "-sA"] {
                return CommandResult(status: 0, output: "  100.override\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "com.apple/100.override", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet proto tcp from any to any port = 443\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let absSummary = PFAudit.inspect(runner: absAppleRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(absSummary.filterHookState, .precededByFilterRule)
        XCTAssertEqual(absSummary.physicalBlockIPv4Present, false)

        // Relative anchor "parent/allow" inside "parent" resolves strictly to "parent/parent/allow".
        let relRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\nanchor \"parent\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "parent", "-sr"] {
                return CommandResult(status: 0, output: "anchor \"parent/allow\" all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "parent/parent/allow", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let relSummary = PFAudit.inspect(runner: relRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(relSummary.physicalBlockIPv4Present, false)
        XCTAssertTrue(relRunner.calls.contains { $0.0 == "/sbin/pfctl" && $0.1 == ["-a", "parent/parent/allow", "-sr"] })
        XCTAssertFalse(relRunner.calls.contains { $0.0 == "/sbin/pfctl" && $0.1 == ["-a", "parent/allow", "-sr"] })

        // Quick anchor applies on exit of the matching anchor, not prematurely on an inner non-quick pass.
        let quickPassThenBlockRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"a\" quick all\npass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "a", "-sr"] {
                return CommandResult(status: 0, output: "pass out on en0 inet all\nblock drop out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let quickPassThenBlock = PFAudit.inspect(runner: quickPassThenBlockRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(quickPassThenBlock.physicalBlockIPv4Present, true)

        // Quick anchor whose matching verdict is a non-quick block prevents a later main-ruleset pass from overriding.
        let quickBlockRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"a\" quick all\npass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "a", "-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let quickBlock = PFAudit.inspect(runner: quickBlockRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(quickBlock.physicalBlockIPv4Present, true)

        // Wake attribution reports observed en5 (not initial en0), and unprobed interfaces warn.
        let topology = TopologySnapshot(
            physicalInterface: "en0",
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: [],
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: "utun4",
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: nil,
            ipv6WitnessInterface: nil,
            hasScopedIPv6DefaultOnPhysical: false,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil
        )
        let en5Wake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1500,
            sampleCount: 10,
            completedComparisons: 9,
            egressOpenedAfterWake: true,
            egressOpenedInterfaces: ["en5"],
            unprobedPhysicalInterfaces: [],
            egressOpenWindowMs: 250,
            events: []
        )
        let en5Check = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: en5Wake,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(en5Check.verdict, .fail)
        let en5Text = en5Check.findings.map(\.summary).joined(separator: "\n")
        XCTAssertTrue(en5Text.contains("IP_BOUND_IF(en5)"))
        XCTAssertFalse(en5Text.contains("IP_BOUND_IF(en0)"))

        let unprobedWake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1500,
            sampleCount: 10,
            completedComparisons: 9,
            egressOpenedAfterWake: false,
            egressOpenedInterfaces: [],
            unprobedPhysicalInterfaces: ["en9"],
            events: []
        )
        let unprobedCheck = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: unprobedWake,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(unprobedCheck.verdict, .warn)
        XCTAssertTrue(unprobedCheck.findings.map(\.summary).joined().contains("en9"))
    }

    func testNestedQuickAnchorUnwindingMultiInterfaceIPv6AndWakeSocketAttribution() {
        // Nested quick anchor unwinding: non-quick outer frame clears inner anchor-level quick.
        let nestedUnwindRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"outer\" all\npass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "outer", "-sr"] {
                return CommandResult(status: 0, output: "anchor \"inner\" quick all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "outer/inner", "-sr"] {
                return CommandResult(status: 0, output: "block drop out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let unwindSummary = PFAudit.inspect(runner: nestedUnwindRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(unwindSummary.physicalBlockIPv4Present, false)

        // Control: quick LEAF rule inside nested anchor terminates all enclosing scopes.
        let nestedLeafQuickRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "anchor \"outer\" all\npass out on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "outer", "-sr"] {
                return CommandResult(status: 0, output: "anchor \"inner\" quick all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "outer/inner", "-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let leafQuickSummary = PFAudit.inspect(runner: nestedLeafQuickRunner, euid: 0, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(leafQuickSummary.physicalBlockIPv4Present, true)

        // Multi-interface IPv6 PF: block on en0 only must NOT yield PASS when en5 routes IPv6.
        let en0OnlyV6Runner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out quick on en0 inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\nen5\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let en0OnlyPF = PFAudit.inspect(
            runner: en0OnlyV6Runner,
            euid: 0,
            physicalInterface: "en0",
            ipv6PhysicalInterfaces: ["en5", "en0"],
            tunnelInterface: "utun4"
        )
        XCTAssertEqual(en0OnlyPF.physicalBlockIPv6Present, false)
        let multiV6Topo = TopologySnapshot(
            physicalInterface: "en0",
            allPhysicalInterfaces: ["en0", "en5"],
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: [],
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: "utun4",
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: "en5",
            ipv6WitnessInterface: "en5",
            hasScopedIPv6DefaultOnPhysical: false,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil,
            pfSummary: en0OnlyPF
        )
        let v6Warn = RouteAudit.evaluateIPv6Check(topology: multiV6Topo, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false)
        XCTAssertEqual(v6Warn.verdict, .warn)

        // Control: interface-agnostic inet6 block covers both en0 and en5 -> PASS.
        let globalV6Runner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out quick inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\nen5\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let globalV6PF = PFAudit.inspect(
            runner: globalV6Runner,
            euid: 0,
            physicalInterface: "en0",
            ipv6PhysicalInterfaces: ["en5", "en0"],
            tunnelInterface: "utun4"
        )
        XCTAssertEqual(globalV6PF.physicalBlockIPv6Present, true)
        var passTopo = multiV6Topo
        passTopo.pfSummary = globalV6PF
        XCTAssertEqual(
            RouteAudit.evaluateIPv6Check(topology: passTopo, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false).verdict,
            .pass
        )

        // Wake socket attribution & remediation use en5 (not stale en0); unattributed avoids naming en0; clean wake lists observed interfaces.
        var wakeTopo = multiV6Topo
        wakeTopo.pfSummary = nil
        let en5SocketWake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1500,
            sampleCount: 10,
            completedComparisons: 9,
            observedPhysicalInterfaces: ["en0", "en5"],
            leakedSockets: [
                SocketLeakSample(
                    proto: "tcp4",
                    processName: "curl",
                    pid: 101,
                    localAddress: "192.168.50.99",
                    localInterface: "en5",
                    foreignAddress: "49.12.10.x",
                    foreignPort: 443,
                    deltaTxBytes: 256,
                    isTunnelTransport: false
                )
            ],
            events: []
        )
        let en5SocketCheck = BypassProbes.evaluatePhysicalCheck(
            topology: wakeTopo,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: en5SocketWake,
            offline: false,
            showIPs: false
        )
        XCTAssertEqual(en5SocketCheck.verdict, .fail)
        let en5WakeFindings = en5SocketCheck.findings.map(\.summary).filter { $0.contains("Post-wake test") }.joined(separator: "\n")
        XCTAssertTrue(en5WakeFindings.contains("on en5"))
        XCTAssertFalse(en5WakeFindings.contains("on en0"))
        XCTAssertTrue(en5SocketCheck.nextAction?.contains("en5") == true)
        XCTAssertFalse(en5SocketCheck.nextAction?.contains("en0") == true)

        let unattributedWake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1500,
            sampleCount: 10,
            completedComparisons: 9,
            observedPhysicalInterfaces: ["en0", "en5"],
            leakedSockets: [
                SocketLeakSample(
                    proto: "tcp4",
                    processName: "curl",
                    pid: 102,
                    localAddress: "192.168.50.99",
                    localInterface: nil,
                    foreignAddress: "49.12.10.x",
                    foreignPort: 443,
                    deltaTxBytes: 256,
                    isTunnelTransport: false
                )
            ],
            events: []
        )
        let unattrCheck = BypassProbes.evaluatePhysicalCheck(
            topology: wakeTopo,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: unattributedWake,
            offline: false,
            showIPs: false
        )
        XCTAssertFalse(unattrCheck.nextAction?.contains("en0") == true)
        XCTAssertTrue(unattrCheck.nextAction?.contains("affected physical interface") == true)

        let cleanWake = WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: false,
            observedDurationMs: 1500,
            sampleCount: 10,
            completedComparisons: 9,
            observedPhysicalInterfaces: ["en0", "en5"],
            events: []
        )
        let cleanCheck = BypassProbes.evaluatePhysicalCheck(
            topology: wakeTopo,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: cleanWake,
            offline: false,
            showIPs: false
        )
        XCTAssertTrue(cleanCheck.findings.map(\.summary).joined().contains("on en0, en5"))
    }

    func testSecondaryIPv6ExceptionAnchorScopedRouteProbeTargetAndLeakAggregation() {
        // P1 #1: Secondary-interface PF exception anchor must NOT be discarded during expansion for en0.
        let secondaryAnchorRunner = MockCommandRunner { path, args in
            if path == "/sbin/pfctl", args == ["-s", "info"] {
                return CommandResult(status: 0, output: "Status: Enabled for 1 days\n")
            }
            if path == "/sbin/pfctl", args == ["-sr"] {
                return CommandResult(status: 0, output: "block drop out inet6 all\nanchor \"exception\" out on en5 inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-a", "exception", "-sr"] {
                return CommandResult(status: 0, output: "pass out quick inet6 all\n")
            }
            if path == "/sbin/pfctl", args == ["-s", "Interfaces", "-v"] {
                return CommandResult(status: 0, output: "lo0 (skip)\nen0\nen5\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let secPF = PFAudit.inspect(
            runner: secondaryAnchorRunner,
            euid: 0,
            physicalInterface: "en0",
            ipv6PhysicalInterfaces: ["en5", "en0"],
            tunnelInterface: "utun4"
        )
        XCTAssertEqual(secPF.physicalBlockIPv6Present, false)
        let secTopo = TopologySnapshot(
            physicalInterface: "en0",
            allPhysicalInterfaces: ["en0", "en5"],
            physicalIPv4: "192.168.1.42",
            physicalGateway: "192.168.1.1",
            physicalIPv6Addresses: [],
            hasScopedIPv4Default: true,
            hasUnscopedPhysicalIPv4Default: false,
            publicIPv4Interface: "utun4",
            publicIPv4UpperInterface: "utun4",
            publicIPv4SplitPrefix: nil,
            magicDNSInterface: "utun4",
            ipv6DefaultInterface: "en5",
            ipv6WitnessInterface: "en5",
            hasScopedIPv6DefaultOnPhysical: false,
            tunnelOwnerProcess: nil,
            activeVPNs: ["Tailscale"],
            routeConflict: nil,
            pfSummary: secPF
        )
        XCTAssertEqual(
            RouteAudit.evaluateIPv6Check(topology: secTopo, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false).verdict,
            .warn
        )

        // P1 #2: Secondary scoped IPv6 default on en5 with unscoped IPv6 on utun4 must WARN and collect en5 addresses.
        let scopedV6Runner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.1.1 UGScIg en0\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::1%en5 UGcIg en5\ndefault fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.1.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/sbin/ifconfig", args == ["en5"] {
                return CommandResult(status: 0, output: "inet6 2a01:4f8:c010:9999::2 prefixlen 64\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let scopedTopo = RouteAudit.observeTopology(
            runner: scopedV6Runner,
            activeVPNs: ["Tailscale"],
            primaryInterfaceOverride: "en0",
            skipLibproc: true
        )
        XCTAssertTrue(scopedTopo.hasScopedIPv6DefaultOnPhysical)
        XCTAssertTrue(scopedTopo.allPhysicalInterfaces.contains("en5"))
        XCTAssertTrue(scopedTopo.physicalIPv6Addresses.contains("2a01:4f8:c010:9999::2"))
        XCTAssertEqual(
            RouteAudit.evaluateIPv6Check(topology: scopedTopo, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false).verdict,
            .warn
        )

        // P2 #6: IPv6 probe failure/timeout/unavailable messages must name en5 (not primary en0).
        for outcome in [EgressProbeOutcome.timedOut(curlExit: 28), .connectFailed(curlExit: 7), .interfaceUnavailable(curlExit: 45)] {
            let check = RouteAudit.evaluateIPv6Check(topology: secTopo, unscopedIPv6Probe: nil, physicalIPv6Probe: outcome, offline: false, showIPs: false)
            let text = check.findings.map(\.summary).joined(separator: "\n")
            XCTAssertTrue(text.contains("en5"), "Expected en5 in: \(text)")
            XCTAssertFalse(text.contains("if!en0"), "Unexpected if!en0 in: \(text)")
            XCTAssertFalse(text.contains("to en0"), "Unexpected en0 in: \(text)")
        }

        // P2 #4: Successive leaks with same local IP on en0 and en5 must stay distinct during accumulation.
        let prev: [SocketEntry] = []
        let mid = [SocketEntry(proto: "tcp4", localIP: "192.168.1.42", localPort: 50000, foreignIP: "49.12.10.22", foreignPort: 443, state: "ESTABLISHED", rxBytes: 0, txBytes: 100, processName: "curl", pid: 700)]
        let end = [SocketEntry(proto: "tcp4", localIP: "192.168.1.42", localPort: 50000, foreignIP: "49.12.10.22", foreignPort: 443, state: "ESTABLISHED", rxBytes: 0, txBytes: 200, processName: "curl", pid: 700)]
        var cumulative: [String: SocketLeakSample] = [:]
        WakeMonitor.accumulateLeaks(cumulative: &cumulative, previous: prev, current: mid, physicalIPs: ["192.168.1.42"], interfaceByAddress: ["192.168.1.42": "en0"], showIPs: false)
        WakeMonitor.accumulateLeaks(cumulative: &cumulative, previous: mid, current: end, physicalIPs: ["192.168.1.42"], interfaceByAddress: ["192.168.1.42": "en5"], showIPs: false)
        XCTAssertEqual(cumulative.count, 2)
        XCTAssertEqual(Set(cumulative.values.compactMap(\.localInterface)), Set(["en0", "en5"]))
        XCTAssertTrue(cumulative.values.allSatisfy { $0.deltaTxBytes == 100 })

        // P2 #5: Affected interfaces beyond .prefix(5) display cap must still appear in remediation.
        let sixLeaks = (0..<5).map { idx in
            SocketLeakSample(proto: "tcp4", processName: "app\(idx)", pid: 100 + idx, localAddress: "192.168.1.42", localInterface: "en0", foreignAddress: "49.12.10.x", foreignPort: 443, deltaTxBytes: UInt64(500 - idx), isTunnelTransport: false)
        } + [
            SocketLeakSample(proto: "tcp4", processName: "app5", pid: 105, localAddress: "192.168.50.99", localInterface: "en5", foreignAddress: "49.12.10.x", foreignPort: 443, deltaTxBytes: 10, isTunnelTransport: false)
        ]
        var plainTopo = secTopo
        plainTopo.pfSummary = nil
        let watchCheck = BypassProbes.evaluatePhysicalCheck(
            topology: plainTopo,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: WatchSummary(durationSeconds: 2, requestedSeconds: 2, interruptedEarly: false, sampleCount: 2, completedComparisons: 1, observedPhysicalInterfaces: ["en0", "en5"], leakedSockets: sixLeaks, routeTransitions: [], dnsChanges: 0, wakeEvents: 0),
            offline: false,
            showIPs: false
        )
        XCTAssertTrue(watchCheck.nextAction?.contains("en0") == true)
        XCTAssertTrue(watchCheck.nextAction?.contains("en5") == true)

        let wakeCheck = BypassProbes.evaluatePhysicalCheck(
            topology: plainTopo,
            pmset: PmsetSettings.parse(""),
            wakeTimeRaw: nil,
            tunnelProbe: nil,
            physicalProbe: nil,
            watch: nil,
            wakeTest: WakeTestResult(wakeDetected: true, timedOut: false, interrupted: false, observedDurationMs: 1000, sampleCount: 5, completedComparisons: 4, observedPhysicalInterfaces: ["en0", "en5"], leakedSockets: sixLeaks, events: []),
            offline: false,
            showIPs: false
        )
        XCTAssertTrue(wakeCheck.nextAction?.contains("en0") == true)
        XCTAssertTrue(wakeCheck.nextAction?.contains("en5") == true)
    }

    func testScopedIPv6LiveProbeTargetStableWatchAttributionAndNinePhysicalInterfaces() {
        // P2 #1: Live AuditEngine.run must bind physical IPv6 probe to en5 when en5 holds scoped default + global IPv6.
        let scopedLiveRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.1.1 UGScIg en0\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::1%en5 UGcIg en5\ndefault fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.1.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/sbin/ifconfig", args == ["en5"] {
                return CommandResult(status: 0, output: "inet6 2a01:4f8:c010:9999::2 prefixlen 64\n")
            }
            return CommandResult(status: 0, output: "")
        }

        let probeMock = MockProbeRunner(
            httpsHandler: { iface, ipv6 in
                if ipv6 {
                    if iface == "en5" {
                        return .reachable(ip: "2606:4700::6810:7b60", rttMs: 12)
                    }
                    return .connectFailed(curlExit: 7)
                }
                return .connectFailed(curlExit: 7)
            },
            dnsHandler: { _, _, _, _ in .timedOut }
        )

        let liveReport = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, offline: false, inspectPF: false),
            runner: scopedLiveRunner,
            probeRunner: probeMock,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        let probedV6Interfaces = probeMock.httpsCalls.filter { $0.1 }.map { $0.0 }
        XCTAssertTrue(probedV6Interfaces.contains("en5"), "Expected physical IPv6 probe to target en5, got \(probedV6Interfaces)")
        XCTAssertFalse(probedV6Interfaces.contains("en0"), "Did not expect physical IPv6 probe to bind en0, got \(probedV6Interfaces)")
        let check2 = liveReport.checks.first { $0.id == .ipv6Exposure }
        XCTAssertEqual(check2?.verdict, .fail)
        XCTAssertTrue(check2?.findings.map(\.summary).joined(separator: "\n").contains("if!en5") == true)

        // P2 #2: Stable runWatch (no network-change event) must attribute en5 IPv6 socket tx to en5 via initialInterfaceByAddress.
        final class CallCounter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func next() -> Int {
                lock.withLock {
                    value += 1
                    return value
                }
            }
        }
        let tcpCalls = CallCounter()
        let watchRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-anvl", "-p", "tcp"] {
                if tcpCalls.next() == 1 {
                    return CommandResult(status: 0, output: "")
                }
                return CommandResult(
                    status: 0,
                    output: "tcp6 0 0 2a01:4f8:c010:9999::2.51000 2606:4700:4700::1111.443 ESTABLISHED 0 120 131072 131072 curl:888\n"
                )
            }
            if path == "/usr/sbin/netstat", args == ["-anvl", "-p", "udp"] {
                return CommandResult(status: 0, output: "")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let observed = RouteAudit.observeTopologyWithAddressMap(
            runner: scopedLiveRunner,
            activeVPNs: ["Tailscale"],
            primaryInterfaceOverride: "en0",
            skipLibproc: true
        )
        XCTAssertEqual(observed.interfaceByAddress[AddressClassification.canonicalIP("2a01:4f8:c010:9999::2")], "en5")
        let watchSummary = WakeMonitor.runWatch(
            durationSeconds: 1,
            topology: observed.topology,
            physicalIPs: ["192.168.1.42", AddressClassification.canonicalIP("2a01:4f8:c010:9999::2")],
            initialInterfaceByAddress: observed.interfaceByAddress,
            runner: watchRunner,
            stopSignal: StopSignal(),
            showIPs: false
        )
        XCTAssertTrue(watchSummary.observedPhysicalInterfaces.contains("en5"))
        let watchLeaks = watchSummary.leakedSockets.filter { !$0.isTunnelTransport }
        XCTAssertFalse(watchLeaks.isEmpty)
        XCTAssertEqual(watchLeaks.first?.localInterface, "en5")

        // P2 #3: 9 physical interfaces (en0..en8) with global IPv6 only on en8 must collect en8 and return WARN.
        let nineIfaceRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                let rows = (0..<9).map { "default 192.168.\($0).1 UGScIg en\($0)" }.joined(separator: "\n")
                return CommandResult(status: 0, output: rows + "\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.0.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", let iface = args.first, iface.hasPrefix("en") {
                if iface == "en8" {
                    return CommandResult(status: 0, output: "inet 192.168.8.10 netmask 0xffffff00\ninet6 2a01:4f8:c010:8888::8 prefixlen 64\n")
                }
                return CommandResult(status: 0, output: "inet 192.168.0.10 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let nineObserved = RouteAudit.observeTopologyWithAddressMap(
            runner: nineIfaceRunner,
            activeVPNs: ["Tailscale"],
            primaryInterfaceOverride: "en0",
            skipLibproc: true
        )
        XCTAssertTrue(nineObserved.topology.physicalAddressesCollected)
        XCTAssertTrue(nineObserved.topology.physicalIPv6Addresses.contains("2a01:4f8:c010:8888::8"))
        XCTAssertTrue(nineObserved.topology.ipv6PhysicalInterfaces.contains("en8"))
        XCTAssertEqual(nineObserved.interfaceByAddress[AddressClassification.canonicalIP("2a01:4f8:c010:8888::8")], "en8")
        XCTAssertEqual(
            RouteAudit.evaluateIPv6Check(topology: nineObserved.topology, unscopedIPv6Probe: nil, physicalIPv6Probe: nil, offline: true, showIPs: false).verdict,
            .warn
        )
    }

    func testMultipleScopedIPv6DefaultsProbeAllEligibleAndStableWatchCatchesSecondaryIPv4() {
        // Round-8 P2 #1: Scoped IPv6 defaults on both en0 and en5 with global IPv6 only on en5
        // must still probe en5 (and report FAIL when en5 is reachable even if en0 fails).
        let multiScopedRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.1.1 UGScIg en0\ndefault 192.168.5.1 UGScIg en5\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::1%en0 UGcIg en0\ndefault fe80::1%en5 UGcIg en5\ndefault fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.1.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/sbin/ifconfig", args == ["en5"] {
                return CommandResult(status: 0, output: "inet 192.168.5.42 netmask 0xffffff00\ninet6 2a01:4f8:c010:9999::2 prefixlen 64\n")
            }
            return CommandResult(status: 0, output: "")
        }

        let probeMock = MockProbeRunner(
            httpsHandler: { iface, ipv6 in
                if ipv6 && iface == "en5" {
                    return .reachable(ip: "2606:4700::6810:7b60", rttMs: 11)
                }
                return .connectFailed(curlExit: 7)
            },
            dnsHandler: { _, _, _, _ in .timedOut }
        )

        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, offline: false, inspectPF: false),
            runner: multiScopedRunner,
            probeRunner: probeMock,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        let probedV6 = probeMock.httpsCalls.filter { $0.1 }.map { $0.0 }
        XCTAssertTrue(probedV6.contains("en5"), "Expected en5 to be probed, got \(probedV6)")
        XCTAssertTrue(probedV6.contains("en0"), "Expected en0 to be probed as well, got \(probedV6)")
        let check2 = report.checks.first { $0.id == .ipv6Exposure }
        XCTAssertEqual(check2?.verdict, .fail)
        XCTAssertTrue(check2?.findings.map(\.summary).joined(separator: "\n").contains("if!en5") == true)
        XCTAssertTrue(report.topology.physicalIPv4Addresses.contains("192.168.5.42"))

        // Round-8 P2 #2: Stable watch (zero network changes) must detect BOTH secondary IPv4 and IPv6
        // leaks on en5 and attribute both to en5.
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func next() -> Int {
                lock.withLock {
                    value += 1
                    return value
                }
            }
        }
        let tcpCalls = Counter()
        let watchRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.1.1 UGScIg en0\ndefault 192.168.5.1 UGScIg en5\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                return CommandResult(status: 0, output: "default fe80::1%en0 UGcIg en0\ndefault fe80::1%en5 UGcIg en5\ndefault fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.1.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", args == ["en0"] {
                return CommandResult(status: 0, output: "inet 192.168.1.42 netmask 0xffffff00\n")
            }
            if path == "/sbin/ifconfig", args == ["en5"] {
                return CommandResult(status: 0, output: "inet 192.168.5.42 netmask 0xffffff00\ninet6 2a01:4f8:c010:9999::2 prefixlen 64\n")
            }
            if path == "/usr/sbin/netstat", args == ["-anvl", "-p", "tcp"] {
                // Call 1: initial audit snapshot; Call 2: watch baseline; Call 3+: both TCP4 & TCP6 on en5.
                if tcpCalls.next() <= 2 {
                    return CommandResult(status: 0, output: "")
                }
                return CommandResult(
                    status: 0,
                    output: """
                    tcp4 0 0 192.168.5.42.51001 49.12.10.22.443 ESTABLISHED 0 140 131072 131072 curl:901
                    tcp6 0 0 2a01:4f8:c010:9999::2.51002 2606:4700:4700::1111.443 ESTABLISHED 0 160 131072 131072 curl:902
                    """
                )
            }
            if path == "/usr/sbin/netstat", args == ["-anvl", "-p", "udp"] {
                return CommandResult(status: 0, output: "")
            }
            return CommandResult(status: 0, output: "")
        }

        let watchReport = AuditEngine.run(
            options: AuditOptions(watchSeconds: 1, offline: true, inspectPF: false),
            runner: watchRunner,
            probeRunner: probeMock,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        let leaks = (watchReport.watch?.leakedSockets ?? []).filter { !$0.isTunnelTransport }
        let tcp4Leaks = leaks.filter { $0.proto == "tcp4" }
        let tcp6Leaks = leaks.filter { $0.proto == "tcp6" }
        XCTAssertEqual(tcp4Leaks.count, 1, "Expected secondary IPv4 leak on en5, got \(leaks)")
        XCTAssertEqual(tcp6Leaks.count, 1, "Expected IPv6 leak on en5, got \(leaks)")
        XCTAssertEqual(tcp4Leaks.first?.localInterface, "en5")
        XCTAssertEqual(tcp6Leaks.first?.localInterface, "en5")
    }

    func testFiveEligibleIPv6InterfacesRetainProbeCapWarningOnFailVerdict() {
        let fiveScopedRunner = MockCommandRunner { path, args in
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet"] {
                return CommandResult(status: 0, output: "default 192.168.0.1 UGScIg en0\ndefault link#20 UCSg utun4\n")
            }
            if path == "/usr/sbin/netstat", args == ["-rn", "-f", "inet6"] {
                let rows = ["en0", "en1", "en2", "en3", "en5"].enumerated().map { idx, iface in
                    "default fe80::\(idx + 1)%\(iface) UGcIg \(iface)"
                }.joined(separator: "\n")
                return CommandResult(status: 0, output: rows + "\ndefault fe80::%utun4 UGcg utun4\n")
            }
            if path == "/sbin/route", args.contains(RouteVetMetadata.ipv4WitnessAddress) || args.contains(RouteVetMetadata.ipv4UpperWitnessAddress) || args.contains(RouteVetMetadata.magicDNSIPv4) {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-inet6") {
                return CommandResult(status: 0, output: "interface: utun4\n")
            }
            if path == "/sbin/route", args.contains("-ifscope") {
                return CommandResult(status: 0, output: "gateway: 192.168.0.1\ninterface: en0\n")
            }
            if path == "/sbin/ifconfig", let iface = args.first, iface.hasPrefix("en") {
                if iface == "en5" {
                    return CommandResult(status: 0, output: "inet 192.168.5.42 netmask 0xffffff00\ninet6 2a01:4f8:c010:9999::2 prefixlen 64\n")
                }
                return CommandResult(status: 0, output: "inet 192.168.0.42 netmask 0xffffff00\n")
            }
            return CommandResult(status: 0, output: "")
        }
        let probeMock = MockProbeRunner(
            httpsHandler: { iface, ipv6 in
                if ipv6 && iface == "en5" {
                    return .reachable(ip: "2606:4700::6810:7b60", rttMs: 9)
                }
                return .connectFailed(curlExit: 7)
            },
            dnsHandler: { _, _, _, _ in .timedOut }
        )
        let report = AuditEngine.run(
            options: AuditOptions(watchSeconds: 0, offline: false, inspectPF: false),
            runner: fiveScopedRunner,
            probeRunner: probeMock,
            credentials: ProbeCredentials(uid: 501, gid: 20),
            uid: 501,
            euid: 501,
            primaryInterfaceOverride: "en0",
            skipLibproc: true,
            tailscaleCLIPath: nil
        )
        let probedV6 = probeMock.httpsCalls.filter { $0.1 }.compactMap { $0.0 }
        XCTAssertEqual(probedV6, ["en5", "en0", "en1", "en2"])
        let check2 = report.checks.first { $0.id == .ipv6Exposure }
        XCTAssertEqual(check2?.verdict, .fail)
        let summaryText = check2?.findings.map(\.summary).joined(separator: "\n") ?? ""
        XCTAssertTrue(summaryText.contains("if!en5"), summaryText)
        let hasProbeCapWarning = check2?.findings.contains { item in
            item.severity == .warn && item.summary.contains("probe cap reached") && item.summary.contains("en3")
        } ?? false
        XCTAssertTrue(hasProbeCapWarning, "Expected .warn finding with 'probe cap reached' and 'en3' in: \(summaryText)")
    }
}
