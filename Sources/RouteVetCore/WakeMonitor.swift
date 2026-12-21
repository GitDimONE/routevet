import Darwin
import Foundation
import IOKit
import IOKit.pwr_mgt
import SystemConfiguration

public struct PmsetSettings: Sendable, Equatable {
    public let powerNap: Int?
    public let tcpKeepAlive: Int?
    public let networkOverSleep: Int?
    public let womp: Int?
    public let standby: Int?
    public let hibernateMode: Int?

    public var riskFlags: [String] {
        var flags: [String] = []
        if powerNap == 1 { flags.append("powernap=1") }
        if tcpKeepAlive == 1 { flags.append("tcpkeepalive=1") }
        if networkOverSleep == 1 { flags.append("networkoversleep=1") }
        if womp == 1 { flags.append("womp=1") }
        return flags
    }

    public static func parse(_ output: String) -> PmsetSettings {
        var map: [String: Int] = [:]
        for line in output.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2, let value = Int(fields[1]) else { continue }
            map[fields[0].lowercased()] = value
        }
        return PmsetSettings(
            powerNap: map["powernap"],
            tcpKeepAlive: map["tcpkeepalive"],
            networkOverSleep: map["networkoversleep"],
            womp: map["womp"],
            standby: map["standby"],
            hibernateMode: map["hibernatemode"]
        )
    }
}

public final class StopSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false

    public init() {}

    public func stop() {
        lock.withLock { stopped = true }
    }

    public var isStopped: Bool {
        lock.withLock { stopped }
    }
}

/// Independently owned state shared safely with C callbacks until after queue drain.
private final class EventCallbackState: @unchecked Sendable {
    private let lock = NSLock()
    private var _networkChanges = 0
    private var _dnsChanges = 0
    private var _wakeCount = 0
    private var _lastWakeUptimeNs: UInt64?
    var powerConnection: io_connect_t = 0

    func recordNetwork(keys: [String]) {
        lock.withLock {
            _networkChanges += 1
            if keys.contains("State:/Network/Global/DNS") {
                _dnsChanges += 1
            }
        }
    }

    func recordWake() {
        lock.withLock {
            _wakeCount += 1
            _lastWakeUptimeNs = DispatchTime.now().uptimeNanoseconds
        }
    }

    var snapshot: (networkChanges: Int, dnsChanges: Int, wakeCount: Int, lastWakeUptimeNs: UInt64?) {
        lock.withLock { (_networkChanges, _dnsChanges, _wakeCount, _lastWakeUptimeNs) }
    }
}

/// Thread-safe observer for `SCDynamicStore` network/DNS changes and IOKit power transitions.
public final class SystemEventObserver: @unchecked Sendable {
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let queue = DispatchQueue(label: "routevet.system-events")
    private let state = EventCallbackState()
    private let lifecycleLock = NSLock()
    private var retainedState: Unmanaged<EventCallbackState>?
    private var store: SCDynamicStore?
    private var powerConnection: io_connect_t = 0
    private var powerPort: IONotificationPortRef?
    private var powerNotifier: io_object_t = 0
    private var isShutDown = false

    public var snapshot: (networkChanges: Int, dnsChanges: Int, wakeCount: Int, lastWakeUptimeNs: UInt64?) {
        state.snapshot
    }

    public init() {
        queue.setSpecific(key: Self.queueKey, value: 1)
        let retained = Unmanaged.passRetained(state)
        retainedState = retained
        let pointer = retained.toOpaque()

        var context = SCDynamicStoreContext(version: 0, info: pointer, retain: nil, release: nil, copyDescription: nil)
        if let ds = SCDynamicStoreCreate(nil, "routevet" as CFString, { _, changed, ptr in
            guard let ptr, let keys = changed as? [String] else { return }
            Unmanaged<EventCallbackState>.fromOpaque(ptr).takeUnretainedValue().recordNetwork(keys: keys)
        }, &context),
        SCDynamicStoreSetNotificationKeys(ds, nil, [
            "State:/Network/Global/(IPv[46]|DNS)",
            "State:/Network/Interface/[^/]+/(IPv[46]|Link)",
        ] as CFArray),
        SCDynamicStoreSetDispatchQueue(ds, queue) {
            store = ds
        }

        powerConnection = IORegisterForSystemPower(pointer, &powerPort, { ptr, _, messageType, argument in
            guard let ptr else { return }
            let cbState = Unmanaged<EventCallbackState>.fromOpaque(ptr).takeUnretainedValue()
            switch messageType {
            // IOKit IOMessage.h macros cannot be imported directly into Swift.
            case 0xe0000300: // kIOMessageSystemHasPoweredOn
                cbState.recordWake()
            case 0xe0000270, 0xe0000280: // kIOMessageCanSystemSleep, kIOMessageSystemWillSleep
                if cbState.powerConnection != 0 {
                    IOAllowPowerChange(cbState.powerConnection, Int(bitPattern: argument))
                }
            default:
                break
            }
        }, &powerNotifier)
        state.powerConnection = powerConnection
        if powerConnection != 0, let port = powerPort {
            IONotificationPortSetDispatchQueue(port, queue)
        }
    }

    public func shutdown() {
        let shouldDrain: Bool = lifecycleLock.withLock {
            guard !isShutDown else { return false }
            isShutDown = true
            return true
        }
        guard shouldDrain else { return }

        if let ds = store {
            SCDynamicStoreSetDispatchQueue(ds, nil)
            store = nil
        }
        if let port = powerPort {
            IONotificationPortSetDispatchQueue(port, nil)
            IODeregisterForSystemPower(&powerNotifier)
            IONotificationPortDestroy(port)
            powerPort = nil
        }
        if DispatchQueue.getSpecific(key: Self.queueKey) == nil {
            queue.sync {}
        }
        if powerConnection != 0 {
            IOServiceClose(powerConnection)
            powerConnection = 0
            state.powerConnection = 0
        }
        retainedState?.release()
        retainedState = nil
    }

    deinit {
        shutdown()
    }
}

public enum WakeMonitor {
    public static func readPmset(runner: any CommandRunning) -> PmsetSettings {
        let out = (try? runner.run("/usr/bin/pmset", ["-g"], timeout: 2))?.output ?? ""
        return PmsetSettings.parse(out)
    }

    public static func readWakeTime(runner: any CommandRunning) -> String? {
        guard let res = try? runner.run("/usr/sbin/sysctl", ["-n", "kern.waketime"], timeout: 2),
              res.status == 0, !res.truncated else { return nil }
        let trimmed = res.output.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// Aggregates incremental deltas between consecutive socket snapshots so transient
    /// sockets transmitting mid-watch are never lost.
    public static func accumulateLeaks(
        cumulative: inout [String: SocketLeakSample],
        previous: [SocketEntry],
        current: [SocketEntry],
        physicalIPs: Set<String>,
        interfaceByAddress: [String: String] = [:],
        showIPs: Bool
    ) {
        let deltas = BypassProbes.diffPhysicalLeaks(
            baseline: previous,
            current: current,
            physicalIPs: physicalIPs,
            interfaceByAddress: interfaceByAddress,
            showIPs: showIPs
        )
        for sample in deltas {
            let ifaceKey = sample.localInterface ?? ""
            let k = "\(sample.proto)|\(sample.processName)|\(sample.pid)|\(ifaceKey)|\(sample.localAddress)|\(sample.foreignAddress):\(sample.foreignPort)"
            if let existing = cumulative[k] {
                cumulative[k] = SocketLeakSample(
                    proto: existing.proto,
                    processName: existing.processName,
                    pid: existing.pid,
                    localAddress: existing.localAddress,
                    localInterface: existing.localInterface ?? sample.localInterface,
                    foreignAddress: existing.foreignAddress,
                    foreignPort: existing.foreignPort,
                    deltaTxBytes: existing.deltaTxBytes + sample.deltaTxBytes,
                    isTunnelTransport: existing.isTunnelTransport
                )
            } else {
                cumulative[k] = sample
            }
        }
    }

    public static func runWatch(
        durationSeconds: Int,
        topology: TopologySnapshot,
        physicalIPs: Set<String>,
        initialInterfaceByAddress: [String: String] = [:],
        runner: any CommandRunning,
        stopSignal: StopSignal,
        showIPs: Bool,
        onProgress: ((Double, Int) -> Void)? = nil
    ) -> WatchSummary {
        guard durationSeconds > 0 else {
            return WatchSummary(
                durationSeconds: 0,
                requestedSeconds: 0,
                interruptedEarly: false,
                sampleCount: 0,
                socketSampleFailures: 0,
                leakedSockets: [],
                routeTransitions: [],
                dnsChanges: 0,
                wakeEvents: 0
            )
        }

        let observer = SystemEventObserver()
        defer { observer.shutdown() }

        var activePhysicalIPs = physicalIPs
        var activeInterfaceByIP: [String: String] = [:]
        for (ip, iface) in initialInterfaceByAddress {
            activeInterfaceByIP[AddressClassification.canonicalIP(ip)] = iface
        }
        if let initPhys = topology.physicalInterface {
            for ip in physicalIPs {
                let canonical = AddressClassification.canonicalIP(ip)
                if activeInterfaceByIP[canonical] == nil {
                    activeInterfaceByIP[canonical] = initPhys
                }
            }
        }
        var observedPhysicalInterfaces: [String] = topology.allPhysicalInterfaces.isEmpty
            ? (topology.physicalInterface.map { [$0] } ?? [])
            : topology.allPhysicalInterfaces
        let baselineSnap = BypassProbes.snapshotSockets(runner: runner)
        var prevSockets: [SocketEntry]? = (baselineSnap.failed || baselineSnap.truncated) ? nil : baselineSnap.entries
        var sampleFailures = (baselineSnap.failed || baselineSnap.truncated) ? 1 : 0
        var addressRefreshFailures = 0
        var completedComparisons = 0
        var sampleCount = 0
        var cumulativeLeaks: [String: SocketLeakSample] = [:]
        var lastNetworkChanges = observer.snapshot.networkChanges
        var lastPublicIface = topology.publicIPv4Interface
        var transitions: [String] = []
        let startNs = DispatchTime.now().uptimeNanoseconds
        let endNs = startNs &+ UInt64(durationSeconds) * 1_000_000_000
        var lastProgressSec = -1
        var interrupted = false

        while DispatchTime.now().uptimeNanoseconds < endNs {
            if stopSignal.isStopped {
                interrupted = true
                break
            }
            usleep(500_000)
            if stopSignal.isStopped {
                interrupted = true
                break
            }
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000_000.0
            let sec = Int(elapsed)
            if sec != lastProgressSec {
                lastProgressSec = sec
                onProgress?(elapsed, durationSeconds)
            }
            let obsNow = observer.snapshot
            if obsNow.networkChanges != lastNetworkChanges {
                lastNetworkChanges = obsNow.networkChanges
                let refreshed = RouteAudit.observeActivePhysicalInterfaces(
                    runner: runner,
                    fallbackInterfaces: topology.allPhysicalInterfaces
                )
                if refreshed.complete {
                    activePhysicalIPs = refreshed.addresses
                    activeInterfaceByIP = refreshed.interfaceByAddress
                } else {
                    activePhysicalIPs.formUnion(refreshed.addresses)
                    for (ip, iface) in refreshed.interfaceByAddress {
                        activeInterfaceByIP[ip] = iface
                    }
                    addressRefreshFailures += 1
                }
                for iface in refreshed.interfaces where !observedPhysicalInterfaces.contains(iface) {
                    observedPhysicalInterfaces.append(iface)
                }
            }
            let snap = BypassProbes.snapshotSockets(runner: runner)
            sampleCount += 1
            if snap.failed || snap.truncated {
                sampleFailures += 1
            } else {
                if let previous = prevSockets {
                    accumulateLeaks(
                        cumulative: &cumulativeLeaks,
                        previous: previous,
                        current: snap.entries,
                        physicalIPs: activePhysicalIPs,
                        interfaceByAddress: activeInterfaceByIP,
                        showIPs: showIPs
                    )
                    completedComparisons += 1
                }
                prevSockets = snap.entries
            }
            let routeText = (try? runner.run("/sbin/route", ["-n", "get", "-inet", RouteVetMetadata.ipv4WitnessAddress], timeout: 1))?.output ?? ""
            let currentIface = RouteAudit.parseRouteGet(routeText)?.interface
            if currentIface != lastPublicIface {
                transitions.append(String(format: "t=%.1fs: %@ -> %@", elapsed, lastPublicIface ?? "none", currentIface ?? "none"))
                lastPublicIface = currentIface
            }
        }

        let actualSeconds = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000_000.0
        let sortedLeaks = cumulativeLeaks.values.sorted {
            if $0.isTunnelTransport != $1.isTunnelTransport { return !$0.isTunnelTransport }
            if $0.deltaTxBytes != $1.deltaTxBytes { return $0.deltaTxBytes > $1.deltaTxBytes }
            return $0.processName < $1.processName
        }
        let obs = observer.snapshot
        return WatchSummary(
            durationSeconds: actualSeconds,
            requestedSeconds: durationSeconds,
            interruptedEarly: interrupted,
            sampleCount: sampleCount,
            completedComparisons: completedComparisons,
            socketSampleFailures: sampleFailures,
            addressRefreshFailures: addressRefreshFailures,
            observedPhysicalInterfaces: observedPhysicalInterfaces,
            leakedSockets: sortedLeaks,
            routeTransitions: transitions,
            dnsChanges: obs.dnsChanges,
            wakeEvents: obs.wakeCount
        )
    }

    public static func runWakeTest(
        timeoutSeconds: Int,
        topology: TopologySnapshot,
        physicalIPs: Set<String>,
        initialInterfaceByAddress: [String: String] = [:],
        runner: any CommandRunning,
        probeRunner: any ProbeRunning,
        credentials: ProbeCredentials?,
        offline: Bool,
        showIPs: Bool = false,
        stopSignal: StopSignal,
        onStatus: ((String) -> Void)? = nil
    ) -> WakeTestResult {
        let observer = SystemEventObserver()
        defer { observer.shutdown() }

        onStatus?("Waiting for sleep/wake event (up to \(timeoutSeconds)s). Put your Mac to sleep now, then wake it. Ctrl-C cancels.")
        let waitEndNs = DispatchTime.now().uptimeNanoseconds &+ UInt64(timeoutSeconds) * 1_000_000_000
        var wakeNs: UInt64?

        while DispatchTime.now().uptimeNanoseconds < waitEndNs {
            if stopSignal.isStopped {
                return WakeTestResult(wakeDetected: false, timedOut: false, interrupted: true, events: [])
            }
            if let detected = observer.snapshot.lastWakeUptimeNs {
                wakeNs = detected
                break
            }
            usleep(100_000)
        }

        guard let t0 = wakeNs else {
            return WakeTestResult(wakeDetected: false, timedOut: true, interrupted: false, events: [])
        }

        onStatus?("Wake detected! Sampling enN routes and TCP/443 reachability for 15s (best-effort loop)...")
        var events: [WakeTimelineEvent] = [
            WakeTimelineEvent(elapsedMs: 0, kind: "wake", detail: "kIOMessageSystemHasPoweredOn observed")
        ]
        var activePhysicalIPs = physicalIPs
        var activeInterfaceByIP: [String: String] = [:]
        for (ip, iface) in initialInterfaceByAddress {
            activeInterfaceByIP[AddressClassification.canonicalIP(ip)] = iface
        }
        if let initPhys = topology.physicalInterface {
            for ip in physicalIPs {
                let canonical = AddressClassification.canonicalIP(ip)
                if activeInterfaceByIP[canonical] == nil {
                    activeInterfaceByIP[canonical] = initPhys
                }
            }
        }
        var activeProbeInterfaces: [String] = topology.physicalInterface.map { [$0] } ?? []
        var observedPhysicalInterfaces: [String] = topology.allPhysicalInterfaces.isEmpty
            ? (topology.physicalInterface.map { [$0] } ?? [])
            : topology.allPhysicalInterfaces
        var egressOpenedInterfaces: [String] = []
        var unprobedPhysicalInterfaces: [String] = []
        var lastNetworkChanges = observer.snapshot.networkChanges
        var addressRefreshFailures = 0

        func refreshPhysicalTopology() {
            let refreshed = RouteAudit.observeActivePhysicalInterfaces(
                runner: runner,
                fallbackInterfaces: topology.allPhysicalInterfaces
            )
            for iface in refreshed.interfaces where !observedPhysicalInterfaces.contains(iface) {
                observedPhysicalInterfaces.append(iface)
            }
            if refreshed.complete {
                activePhysicalIPs = refreshed.addresses
                activeInterfaceByIP = refreshed.interfaceByAddress
                activeProbeInterfaces = refreshed.ipv4Interfaces
            } else {
                activePhysicalIPs.formUnion(refreshed.addresses)
                for (ip, iface) in refreshed.interfaceByAddress {
                    activeInterfaceByIP[ip] = iface
                }
                for iface in refreshed.ipv4Interfaces where !activeProbeInterfaces.contains(iface) {
                    activeProbeInterfaces.append(iface)
                }
                addressRefreshFailures += 1
            }
        }

        refreshPhysicalTopology()
        var lastRefreshNs = DispatchTime.now().uptimeNanoseconds

        let baselineSnap = BypassProbes.snapshotSockets(runner: runner)
        var prevSockets: [SocketEntry]? = (baselineSnap.failed || baselineSnap.truncated) ? nil : baselineSnap.entries
        var socketSampleFailures = (baselineSnap.failed || baselineSnap.truncated) ? 1 : 0
        var routeSampleFailures = 0
        var probeFailures = 0
        var completedComparisons = 0
        var cumulativeLeaks: [String: SocketLeakSample] = [:]
        let sampleEndNs = t0 &+ 15_000_000_000

        var routeFallbackStartMs: Int?
        var routeFallbackEndMs: Int?
        var egressOpenStartMs: Int?
        var egressOpenEndMs: Int?
        var egressOpened = false
        var tunnelReassertedMs: Int?
        var lastIface: String?
        var lastElapsedMs = 0
        var sampleCount = 0

        while DispatchTime.now().uptimeNanoseconds < sampleEndNs && !stopSignal.isStopped {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let elapsedMs = Int((nowNs - t0) / 1_000_000)
            lastElapsedMs = elapsedMs
            sampleCount += 1

            let obsNow = observer.snapshot
            if obsNow.networkChanges != lastNetworkChanges || (nowNs &- lastRefreshNs) >= 2_000_000_000 {
                lastNetworkChanges = obsNow.networkChanges
                lastRefreshNs = nowNs
                refreshPhysicalTopology()
            }

            let routeRes = try? runner.run("/sbin/route", ["-n", "get", "-inet", RouteVetMetadata.ipv4WitnessAddress], timeout: 0.4)
            let parsedIface = (routeRes?.status == 0 && routeRes?.truncated == false)
                ? RouteAudit.parseRouteGet(routeRes?.output ?? "")?.interface
                : nil
            let routeCombined = (routeRes?.output ?? "") + "\n" + (routeRes?.errorOutput ?? "")
            let routeValid = (routeRes != nil && routeRes?.truncated == false)
                && ((routeRes?.status == 0 && parsedIface != nil)
                    || routeCombined.contains("not in table")
                    || routeCombined.contains("Network is unreachable"))
            if routeValid {
                if parsedIface != lastIface {
                    events.append(WakeTimelineEvent(elapsedMs: elapsedMs, kind: "route", detail: "\(lastIface ?? "none") -> \(parsedIface ?? "none")"))
                    if let iface = parsedIface, RouteAudit.isPhysical(iface), routeFallbackStartMs == nil {
                        routeFallbackStartMs = elapsedMs
                    }
                    if let iface = parsedIface, RouteAudit.isTunnel(iface) {
                        if tunnelReassertedMs == nil { tunnelReassertedMs = elapsedMs }
                        if routeFallbackStartMs != nil && routeFallbackEndMs == nil { routeFallbackEndMs = elapsedMs }
                    }
                    lastIface = parsedIface
                }
            } else {
                routeSampleFailures += 1
            }

            if !offline {
                let targets = Array(activeProbeInterfaces.prefix(4))
                if activeProbeInterfaces.count > 4 {
                    for overflow in activeProbeInterfaces.dropFirst(4) where !unprobedPhysicalInterfaces.contains(overflow) {
                        unprobedPhysicalInterfaces.append(overflow)
                    }
                }
                if targets.isEmpty {
                    probeFailures += 1
                } else {
                    var anyConnected = false
                    var lastCloseDetail: String?
                    for iface in targets {
                        let outcome = probeRunner.probeFastTCP(
                            interface: iface,
                            hostIPv4: RouteVetMetadata.ipv4WitnessAddress,
                            port: 443,
                            timeoutMs: 120,
                            credentials: credentials
                        )
                        switch outcome {
                        case .connected(let rttMs):
                            anyConnected = true
                            if !egressOpenedInterfaces.contains(iface) {
                                egressOpenedInterfaces.append(iface)
                            }
                            if !egressOpened {
                                egressOpened = true
                                egressOpenStartMs = elapsedMs
                                events.append(WakeTimelineEvent(elapsedMs: elapsedMs, kind: "egress-open", detail: "IP_BOUND_IF(\(iface)) TCP/443 connected (\(rttMs)ms)"))
                            }
                            egressOpenEndMs = nil
                        case .connectFailed(let reason):
                            lastCloseDetail = "IP_BOUND_IF(\(iface)) TCP/443 failed (\(reason))"
                        case .timedOut:
                            lastCloseDetail = "IP_BOUND_IF(\(iface)) TCP/443 timed out"
                        case .skipped, .localError:
                            probeFailures += 1
                        case .answered:
                            break
                        }
                    }
                    if !anyConnected && egressOpened && egressOpenEndMs == nil, let lastCloseDetail {
                        egressOpenEndMs = elapsedMs
                        events.append(WakeTimelineEvent(elapsedMs: elapsedMs, kind: "egress-closed", detail: lastCloseDetail))
                    }
                }
            }

            let snap = BypassProbes.snapshotSockets(runner: runner)
            if snap.failed || snap.truncated {
                socketSampleFailures += 1
            } else {
                if let previous = prevSockets {
                    accumulateLeaks(
                        cumulative: &cumulativeLeaks,
                        previous: previous,
                        current: snap.entries,
                        physicalIPs: activePhysicalIPs,
                        interfaceByAddress: activeInterfaceByIP,
                        showIPs: showIPs
                    )
                    completedComparisons += 1
                }
                prevSockets = snap.entries
            }

            usleep(50_000)
        }

        let observedDurationMs = max(lastElapsedMs, Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000))
        let sortedLeaks = cumulativeLeaks.values.sorted {
            if $0.isTunnelTransport != $1.isTunnelTransport { return !$0.isTunnelTransport }
            if $0.deltaTxBytes != $1.deltaTxBytes { return $0.deltaTxBytes > $1.deltaTxBytes }
            return $0.processName < $1.processName
        }
        let nonTunnelLeaks = sortedLeaks.filter { !$0.isTunnelTransport }
        for leak in nonTunnelLeaks.prefix(3) {
            events.append(WakeTimelineEvent(elapsedMs: observedDurationMs, kind: "socket-tx", detail: "\(leak.processName):\(leak.pid) +\(leak.deltaTxBytes) B to \(leak.foreignAddress):\(leak.foreignPort)"))
        }

        let routeFallbackWindowMs = routeFallbackStartMs.map { max(0, (routeFallbackEndMs ?? observedDurationMs) - $0) }
        let egressOpenWindowMs = egressOpenStartMs.map { max(0, (egressOpenEndMs ?? observedDurationMs) - $0) }

        return WakeTestResult(
            wakeDetected: true,
            timedOut: false,
            interrupted: stopSignal.isStopped,
            observedDurationMs: observedDurationMs,
            sampleCount: sampleCount,
            completedComparisons: completedComparisons,
            egressOpenedAfterWake: egressOpened,
            egressOpenedInterfaces: egressOpenedInterfaces,
            unprobedPhysicalInterfaces: unprobedPhysicalInterfaces,
            observedPhysicalInterfaces: observedPhysicalInterfaces,
            routeFallbackWindowMs: routeFallbackWindowMs,
            egressOpenWindowMs: egressOpenWindowMs,
            leakWindowMs: egressOpenWindowMs,
            tunnelReassertedMs: tunnelReassertedMs,
            leakedSockets: sortedLeaks,
            socketSampleFailures: socketSampleFailures,
            routeSampleFailures: routeSampleFailures,
            probeFailures: probeFailures,
            addressRefreshFailures: addressRefreshFailures,
            events: events
        )
    }
}
