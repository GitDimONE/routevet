import Foundation

public enum AuditEngine {
    public static func run(
        options: AuditOptions,
        runner: any CommandRunning = SystemCommandRunner(),
        probeRunner: any ProbeRunning = SystemProbeRunner(),
        credentials: ProbeCredentials? = SystemCommandRunner.resolveProbeCredentials(),
        stopSignal: StopSignal = StopSignal(),
        uid: UInt32 = getuid(),
        euid: UInt32 = geteuid(),
        primaryInterfaceOverride: String? = nil,
        skipLibproc: Bool = false,
        tailscaleCLIPath: String? = TailscaleAudit.locateTailscaleCLI(elevated: geteuid() == 0),
        onStatus: ((String) -> Void)? = nil
    ) -> AuditReport {
        let now = ISO8601DateFormatter().string(from: Date())
        let osVersion = ProcessInfo.processInfo.operatingSystemVersion
        let osText = "\(osVersion.majorVersion).\(osVersion.minorVersion).\(osVersion.patchVersion)"
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif

        let host = HostInfo(
            osVersion: osText,
            architecture: arch,
            uid: uid,
            euid: euid,
            elevated: euid == 0,
            probeUID: credentials?.uid,
            ipsMasked: !options.showIPs,
            offline: options.offline
        )

        onStatus?("Inspecting routes, interfaces, and DNS tables...")
        let activeVPNs = TailscaleAudit.activeVPNs(runner: runner)
        let observed = RouteAudit.observeTopologyWithAddressMap(
            runner: runner,
            activeVPNs: activeVPNs,
            primaryInterfaceOverride: primaryInterfaceOverride,
            skipLibproc: skipLibproc
        )
        var topology = observed.topology
        let initialInterfaceByAddress = observed.interfaceByAddress

        if options.inspectPF && !stopSignal.isStopped {
            onStatus?("Inspecting kernel PF (read-only)...")
            var ipv6PhysTargets: [String] = []
            for candidate in [topology.ipv6WitnessInterface, topology.ipv6DefaultInterface] + topology.ipv6PhysicalInterfaces + topology.allPhysicalInterfaces + [topology.physicalInterface] {
                if let iface = candidate, RouteAudit.isPhysical(iface), !ipv6PhysTargets.contains(iface) {
                    ipv6PhysTargets.append(iface)
                }
            }
            topology.pfSummary = PFAudit.inspect(
                runner: runner,
                euid: euid,
                physicalInterface: topology.physicalInterface,
                ipv6PhysicalInterfaces: ipv6PhysTargets,
                tunnelInterface: topology.publicIPv4Interface.flatMap { RouteAudit.isTunnel($0) ? $0 : nil }
            )
        }

        let pmset = stopSignal.isStopped ? PmsetSettings.parse("") : WakeMonitor.readPmset(runner: runner)
        let wakeTimeRaw = stopSignal.isStopped ? nil : WakeMonitor.readWakeTime(runner: runner)
        let dnsRes = stopSignal.isStopped ? nil : (try? runner.run("/usr/sbin/scutil", ["--dns"], timeout: 2))
        let resolvers = (dnsRes?.status == 0 && dnsRes?.truncated == false) ? DNSAudit.parseScutilDNS(dnsRes?.output ?? "") : []
        let socketSnap = stopSignal.isStopped ? SocketSnapshotResult(entries: []) : BypassProbes.snapshotSockets(runner: runner)

        // Look up routes for non-MagicDNS global resolver #1 nameservers to avoid false positives
        // when corporate resolvers route inside a tunnel interface.
        var resolverRoutes: [String: String] = [:]
        if !stopSignal.isStopped, let primary = resolvers.first(where: { !$0.scoped && $0.number == 1 }) {
            for server in primary.nonMulticastServers.prefix(4) {
                if server == RouteVetMetadata.magicDNSIPv4 || server == RouteVetMetadata.magicDNSIPv6 { continue }
                let bare = String(server.split(separator: "%", maxSplits: 1).first ?? "")
                let isV6 = bare.contains(":")
                let familyArg = isV6 ? "-inet6" : "-inet"
                if let res = try? runner.run("/sbin/route", ["-n", "get", familyArg, bare], timeout: 1),
                   res.status == 0, !res.truncated,
                   let iface = RouteAudit.parseRouteGet(res.output)?.interface {
                    resolverRoutes[server] = iface
                }
            }
        }

        var physicalIPs = Set<String>()
        for v4 in topology.physicalIPv4Addresses { physicalIPs.insert(v4) }
        for v6 in topology.physicalIPv6Addresses { physicalIPs.insert(AddressClassification.canonicalIP(v6)) }
        for ip in initialInterfaceByAddress.keys { physicalIPs.insert(AddressClassification.canonicalIP(ip)) }
        let mdnsPhysical = BypassProbes.physicalMDNSSockets(in: socketSnap.entries, physicalIPs: physicalIPs)

        var tunnelIPv4Probe: EgressProbeOutcome?
        var physicalIPv4Probe: EgressProbeOutcome?
        var unscopedIPv6Probe: EgressProbeOutcome?
        var physicalIPv6Probes: [InterfaceEgressProbe] = []
        var unprobedIPv6Interfaces: [String] = []
        var dnsProbes: [DNSProbeResult] = []

        if !options.offline && !stopSignal.isStopped {
            onStatus?("Running bounded read-only egress and DNS probes...")
            if let pubIface = topology.publicIPv4Interface, RouteAudit.isTunnel(pubIface), !stopSignal.isStopped {
                tunnelIPv4Probe = probeRunner.probeHTTPSEgress(interface: pubIface, ipv6: false, credentials: credentials)
            }
            if let phys = topology.physicalInterface, !stopSignal.isStopped {
                physicalIPv4Probe = probeRunner.probeHTTPSEgress(interface: phys, ipv6: false, credentials: credentials)
                let shouldProbeV6 = !topology.physicalIPv6Addresses.isEmpty
                    || topology.ipv6WitnessInterface.map(RouteAudit.isPhysical) == true
                    || topology.ipv6DefaultInterface.map(RouteAudit.isPhysical) == true
                    || topology.hasScopedIPv6DefaultOnPhysical
                if shouldProbeV6 && !stopSignal.isStopped {
                    // Distinct unscoped OS-routed probe vs interface-bound physical probes.
                    unscopedIPv6Probe = probeRunner.probeHTTPSEgress(interface: nil, ipv6: true, credentials: credentials)
                    var v6Targets: [String] = []
                    for candidate in [topology.ipv6WitnessInterface, topology.ipv6DefaultInterface].compactMap({ $0 }).filter(RouteAudit.isPhysical) + topology.ipv6PhysicalInterfaces {
                        if !v6Targets.contains(candidate) { v6Targets.append(candidate) }
                    }
                    if v6Targets.isEmpty { v6Targets = [phys] }
                    let maxV6Probes = 4
                    if v6Targets.count > maxV6Probes {
                        unprobedIPv6Interfaces = Array(v6Targets.dropFirst(maxV6Probes))
                    }
                    for v6Target in v6Targets.prefix(maxV6Probes) where !stopSignal.isStopped {
                        let outcome = probeRunner.probeHTTPSEgress(interface: v6Target, ipv6: true, credentials: credentials)
                        physicalIPv6Probes.append(InterfaceEgressProbe(interface: v6Target, outcome: outcome))
                    }
                }

                var dnsTargets: [String] = []
                for block in resolvers where block.scoped && block.interface == phys {
                    for ns in block.nonMulticastServers where AddressClassification.validIPv4(ns) {
                        if !dnsTargets.contains(ns) { dnsTargets.append(ns) }
                    }
                }
                if !dnsTargets.contains(RouteVetMetadata.fallbackDNSServer) {
                    dnsTargets.append(RouteVetMetadata.fallbackDNSServer)
                }

                for server in dnsTargets.prefix(2) where !stopSignal.isStopped {
                    let udp = probeRunner.probeDNS(
                        transport: "UDP/53",
                        interface: phys,
                        server: server,
                        port: 53,
                        timeoutMs: 1500,
                        credentials: credentials
                    )
                    dnsProbes.append(DNSProbeResult(transport: "UDP/53", interface: phys, server: server, port: 53, outcome: udp))
                }
                if !stopSignal.isStopped {
                    let dot = probeRunner.probeDNS(
                        transport: "TCP/853",
                        interface: phys,
                        server: RouteVetMetadata.fallbackDNSServer,
                        port: 853,
                        timeoutMs: 1500,
                        credentials: credentials
                    )
                    dnsProbes.append(DNSProbeResult(
                        transport: "TCP/853",
                        interface: phys,
                        server: RouteVetMetadata.fallbackDNSServer,
                        port: 853,
                        outcome: dot
                    ))
                }
            }
        }

        let tailscaleInfo: (status: TailscaleStatusSnapshot?, prefs: TailscalePrefsSnapshot?, note: String?) = stopSignal.isStopped
            ? (nil, nil, nil)
            : TailscaleAudit.inspectReadOnly(
                topology: topology,
                runner: runner,
                credentials: credentials,
                euid: euid,
                cliPath: tailscaleCLIPath
            )

        var wakeResult: WakeTestResult?
        if options.wakeTest {
            if stopSignal.isStopped {
                wakeResult = WakeTestResult(wakeDetected: false, timedOut: false, interrupted: true, events: [])
            } else {
                wakeResult = WakeMonitor.runWakeTest(
                    timeoutSeconds: options.wakeTimeoutSeconds,
                    topology: topology,
                    physicalIPs: physicalIPs,
                    initialInterfaceByAddress: initialInterfaceByAddress,
                    runner: runner,
                    probeRunner: probeRunner,
                    credentials: credentials,
                    offline: options.offline,
                    showIPs: options.showIPs,
                    stopSignal: stopSignal,
                    onStatus: onStatus
                )
            }
        }

        var watchSummary: WatchSummary?
        if options.watchSeconds > 0 && !options.wakeTest {
            if stopSignal.isStopped {
                watchSummary = WatchSummary(
                    durationSeconds: 0,
                    requestedSeconds: options.watchSeconds,
                    interruptedEarly: true,
                    sampleCount: 0,
                    completedComparisons: 0,
                    socketSampleFailures: 0,
                    addressRefreshFailures: 0,
                    leakedSockets: [],
                    routeTransitions: [],
                    dnsChanges: 0,
                    wakeEvents: 0
                )
            } else {
                watchSummary = WakeMonitor.runWatch(
                    durationSeconds: options.watchSeconds,
                    topology: topology,
                    physicalIPs: physicalIPs,
                    initialInterfaceByAddress: initialInterfaceByAddress,
                    runner: runner,
                    stopSignal: stopSignal,
                    showIPs: options.showIPs,
                    onProgress: { elapsed, total in
                        onStatus?(String(format: "Watching enN / routes / DNS (%.0f/%ds, Ctrl-C finishes early)...", elapsed, total))
                    }
                )
            }
        }

        let check1 = BypassProbes.evaluatePhysicalCheck(
            topology: topology,
            pmset: pmset,
            wakeTimeRaw: wakeTimeRaw,
            tunnelProbe: tunnelIPv4Probe,
            physicalProbe: physicalIPv4Probe,
            watch: watchSummary,
            wakeTest: wakeResult,
            offline: options.offline,
            showIPs: options.showIPs
        )
        let check2 = RouteAudit.evaluateIPv6Check(
            topology: topology,
            unscopedIPv6Probe: unscopedIPv6Probe,
            physicalIPv6Probes: physicalIPv6Probes,
            unprobedIPv6Interfaces: unprobedIPv6Interfaces,
            offline: options.offline,
            showIPs: options.showIPs
        )
        let check3 = DNSAudit.evaluateDNSCheck(
            topology: topology,
            resolvers: resolvers,
            resolverRoutes: resolverRoutes,
            probes: dnsProbes,
            mdnsPhysicalSockets: mdnsPhysical,
            offline: options.offline,
            showIPs: options.showIPs
        )
        let check4 = TailscaleAudit.evaluateFallbackCheck(
            topology: topology,
            tailscaleStatus: tailscaleInfo.status,
            tailscalePrefs: tailscaleInfo.prefs,
            tailscaleNote: tailscaleInfo.note,
            physicalProbe: physicalIPv4Probe,
            offline: options.offline
        )

        var checks = [check1, check2, check3, check4]
        if let pfNote = topology.pfSummary?.requiresRootNote {
            checks[0] = CheckResult(
                id: checks[0].id,
                number: checks[0].number,
                title: checks[0].title,
                verdict: checks[0].verdict,
                findings: checks[0].findings + [EvidenceItem(severity: .skip, summary: pfNote)],
                nextAction: checks[0].nextAction
            )
        }

        let report = AuditReport(
            timestampISO8601: now,
            host: host,
            topology: topology,
            checks: checks,
            watch: watchSummary,
            wakeTest: wakeResult
        )
        return ReportSanitizer.sanitize(report, showIPs: options.showIPs)
    }
}
