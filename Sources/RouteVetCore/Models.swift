import Foundation

public enum RouteVetMetadata {
    public static let toolName = "routevet"
    public static let version = "0.1.0"
    public static let schemaVersion = 1
    public static let vesperURL = "https://github.com/GitDimONE/vesper"
    public static let ipv4WitnessAddress = "104.16.123.96"
    public static let ipv4UpperWitnessAddress = "198.41.0.4"
    public static let ipv6WitnessAddress = "2606:4700::6810:7b60"
    public static let witnessHost = "www.cloudflare.com"
    public static let magicDNSIPv4 = "100.100.100.100"
    public static let magicDNSIPv6 = "fd7a:115c:a1e0::53"
    public static let fallbackDNSServer = "1.1.1.1"
    public static let tailscaleAppCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
}

public enum Verdict: String, Codable, Sendable, Equatable {
    case pass = "PASS"
    case fail = "FAIL"
    case warn = "WARN"
    case skip = "SKIP"
}

public enum CheckID: String, Codable, Sendable, Equatable {
    case physicalEnBypass
    case ipv6Exposure
    case dnsBypass
    case tailscaleFallback
}

public struct EvidenceItem: Codable, Sendable, Equatable {
    public let severity: Verdict
    public let summary: String
    public let detail: String?

    public init(severity: Verdict, summary: String, detail: String? = nil) {
        self.severity = severity
        self.summary = summary
        self.detail = detail
    }
}

public struct CheckResult: Codable, Sendable, Equatable {
    public let id: CheckID
    public let number: Int
    public let title: String
    public let verdict: Verdict
    public let findings: [EvidenceItem]
    public let nextAction: String?

    public init(
        id: CheckID,
        number: Int,
        title: String,
        verdict: Verdict,
        findings: [EvidenceItem],
        nextAction: String? = nil
    ) {
        self.id = id
        self.number = number
        self.title = title
        self.verdict = verdict
        self.findings = findings
        self.nextAction = nextAction
    }
}

public struct AuditOptions: Codable, Sendable, Equatable {
    public var watchSeconds: Int
    public var wakeTest: Bool
    public var wakeTimeoutSeconds: Int
    public var offline: Bool
    public var inspectPF: Bool
    public var showIPs: Bool
    public var jsonOutput: Bool
    public var noColor: Bool

    public init(
        watchSeconds: Int = 30,
        wakeTest: Bool = false,
        wakeTimeoutSeconds: Int = 180,
        offline: Bool = false,
        inspectPF: Bool = false,
        showIPs: Bool = false,
        jsonOutput: Bool = false,
        noColor: Bool = false
    ) {
        self.watchSeconds = min(max(0, watchSeconds), 300)
        self.wakeTest = wakeTest
        self.wakeTimeoutSeconds = min(max(10, wakeTimeoutSeconds), 600)
        self.offline = offline
        self.inspectPF = inspectPF
        self.showIPs = showIPs
        self.jsonOutput = jsonOutput
        self.noColor = noColor
    }
}

public struct HostInfo: Codable, Sendable, Equatable {
    public let osVersion: String
    public let architecture: String
    public let uid: UInt32
    public let euid: UInt32
    public let elevated: Bool
    public let probeUID: UInt32?
    public let ipsMasked: Bool
    public let offline: Bool

    public init(
        osVersion: String,
        architecture: String,
        uid: UInt32,
        euid: UInt32,
        elevated: Bool,
        probeUID: UInt32?,
        ipsMasked: Bool,
        offline: Bool
    ) {
        self.osVersion = osVersion
        self.architecture = architecture
        self.uid = uid
        self.euid = euid
        self.elevated = elevated
        self.probeUID = probeUID
        self.ipsMasked = ipsMasked
        self.offline = offline
    }
}

public enum FilterHookState: String, Codable, Sendable, Equatable {
    case compatible
    case missing
    case precededByFilterRule
}

public struct PFSummary: Codable, Sendable, Equatable {
    public let inspected: Bool
    public let requiresRootNote: String?
    public let infoReadSucceeded: Bool
    public let rulesReadSucceeded: Bool
    public let statesReadSucceeded: Bool
    public let enabled: Bool?
    public let filterHookState: FilterHookState?
    public let skippedInterfaces: [String]
    public let physicalBlockIPv4Present: Bool?
    public let physicalBlockIPv6Present: Bool?
    public let declaredAnchors: [String]
    public let enforcingAnchors: [String]
    public let activeAnchors: [String]
    public let physicalStateCount: Int?
    public let globalStateCount: Int?

    public init(
        inspected: Bool,
        requiresRootNote: String? = nil,
        infoReadSucceeded: Bool = false,
        rulesReadSucceeded: Bool = false,
        statesReadSucceeded: Bool = false,
        enabled: Bool? = nil,
        filterHookState: FilterHookState? = nil,
        skippedInterfaces: [String] = [],
        physicalBlockIPv4Present: Bool? = nil,
        physicalBlockIPv6Present: Bool? = nil,
        declaredAnchors: [String] = [],
        enforcingAnchors: [String] = [],
        activeAnchors: [String]? = nil,
        physicalStateCount: Int? = nil,
        globalStateCount: Int? = nil
    ) {
        self.inspected = inspected
        self.requiresRootNote = requiresRootNote
        self.infoReadSucceeded = infoReadSucceeded
        self.rulesReadSucceeded = rulesReadSucceeded
        self.statesReadSucceeded = statesReadSucceeded
        self.enabled = enabled
        self.filterHookState = filterHookState
        self.skippedInterfaces = skippedInterfaces
        self.physicalBlockIPv4Present = physicalBlockIPv4Present
        self.physicalBlockIPv6Present = physicalBlockIPv6Present
        self.declaredAnchors = declaredAnchors
        self.enforcingAnchors = enforcingAnchors
        self.activeAnchors = activeAnchors ?? enforcingAnchors
        self.physicalStateCount = physicalStateCount
        self.globalStateCount = globalStateCount
    }
}

public struct TopologySnapshot: Codable, Sendable, Equatable {
    public let physicalInterface: String?
    public let allPhysicalInterfaces: [String]
    public let physicalIPv4: String?
    public let physicalIPv4Addresses: [String]
    public let physicalGateway: String?
    public let physicalIPv6Addresses: [String]
    public let physicalAddressesCollected: Bool
    public let hasScopedIPv4Default: Bool
    public let hasUnscopedPhysicalIPv4Default: Bool
    public let publicIPv4Interface: String?
    public let publicIPv4UpperInterface: String?
    public let publicIPv4SplitPrefix: String?
    public let magicDNSInterface: String?
    public let ipv6DefaultInterface: String?
    public let ipv6WitnessInterface: String?
    public let ipv6PhysicalInterfaces: [String]
    public let hasScopedIPv6DefaultOnPhysical: Bool
    public let competingTunnelInterfaces: [String]
    public let routeCollectionComplete: Bool
    public let tunnelOwnerProcess: String?
    public let activeVPNs: [String]
    public let routeConflict: String?
    public var pfSummary: PFSummary?

    /// True only when public IPv4 egress routes traverse a `utunN` interface.
    public var hasActiveEgressTunnel: Bool {
        if let iface = publicIPv4Interface, RouteAudit.isTunnel(iface) { return true }
        if let iface = publicIPv4UpperInterface, RouteAudit.isTunnel(iface) { return true }
        return false
    }

    /// True when MagicDNS routes via `utunN` while public IPv4 remains on physical `enN` (tailnet-only mode).
    public var hasTailnetOverlayOnly: Bool {
        !hasActiveEgressTunnel && magicDNSInterface.map(RouteAudit.isTunnel) == true
    }

    public var hasActiveTunnel: Bool {
        hasActiveEgressTunnel
    }

    public var hasConnectedServiceWithoutTunnelRoute: Bool {
        !hasActiveEgressTunnel && !hasTailnetOverlayOnly && !activeVPNs.isEmpty
    }

    public init(
        physicalInterface: String?,
        allPhysicalInterfaces: [String]? = nil,
        physicalIPv4: String?,
        physicalIPv4Addresses: [String]? = nil,
        physicalGateway: String?,
        physicalIPv6Addresses: [String],
        physicalAddressesCollected: Bool = true,
        hasScopedIPv4Default: Bool,
        hasUnscopedPhysicalIPv4Default: Bool,
        publicIPv4Interface: String?,
        publicIPv4UpperInterface: String? = nil,
        publicIPv4SplitPrefix: String?,
        magicDNSInterface: String?,
        ipv6DefaultInterface: String?,
        ipv6WitnessInterface: String?,
        ipv6PhysicalInterfaces: [String] = [],
        hasScopedIPv6DefaultOnPhysical: Bool,
        competingTunnelInterfaces: [String] = [],
        routeCollectionComplete: Bool = true,
        tunnelOwnerProcess: String?,
        activeVPNs: [String],
        routeConflict: String?,
        pfSummary: PFSummary? = nil
    ) {
        self.physicalInterface = physicalInterface
        self.allPhysicalInterfaces = allPhysicalInterfaces ?? physicalInterface.map { [$0] } ?? []
        self.physicalIPv4 = physicalIPv4
        self.physicalIPv4Addresses = physicalIPv4Addresses ?? physicalIPv4.map { [$0] } ?? []
        self.physicalGateway = physicalGateway
        self.physicalIPv6Addresses = physicalIPv6Addresses
        self.physicalAddressesCollected = physicalAddressesCollected
        self.hasScopedIPv4Default = hasScopedIPv4Default
        self.hasUnscopedPhysicalIPv4Default = hasUnscopedPhysicalIPv4Default
        self.publicIPv4Interface = publicIPv4Interface
        self.publicIPv4UpperInterface = publicIPv4UpperInterface
        self.publicIPv4SplitPrefix = publicIPv4SplitPrefix
        self.magicDNSInterface = magicDNSInterface
        self.ipv6DefaultInterface = ipv6DefaultInterface
        self.ipv6WitnessInterface = ipv6WitnessInterface
        self.ipv6PhysicalInterfaces = ipv6PhysicalInterfaces
        self.hasScopedIPv6DefaultOnPhysical = hasScopedIPv6DefaultOnPhysical
        self.competingTunnelInterfaces = competingTunnelInterfaces
        self.routeCollectionComplete = routeCollectionComplete
        self.tunnelOwnerProcess = tunnelOwnerProcess
        self.activeVPNs = activeVPNs
        self.routeConflict = routeConflict
        self.pfSummary = pfSummary
    }
}

public struct SocketLeakSample: Codable, Sendable, Equatable {
    public let proto: String
    public let processName: String
    public let pid: Int
    public let localAddress: String
    public let localInterface: String?
    public let foreignAddress: String
    public let foreignPort: UInt16
    public let deltaTxBytes: UInt64
    public let isTunnelTransport: Bool

    public init(
        proto: String,
        processName: String,
        pid: Int,
        localAddress: String,
        localInterface: String? = nil,
        foreignAddress: String,
        foreignPort: UInt16,
        deltaTxBytes: UInt64,
        isTunnelTransport: Bool
    ) {
        self.proto = proto
        self.processName = processName
        self.pid = pid
        self.localAddress = localAddress
        self.localInterface = localInterface
        self.foreignAddress = foreignAddress
        self.foreignPort = foreignPort
        self.deltaTxBytes = deltaTxBytes
        self.isTunnelTransport = isTunnelTransport
    }
}

public struct WatchSummary: Codable, Sendable, Equatable {
    public let durationSeconds: Double
    public let requestedSeconds: Int
    public let interruptedEarly: Bool
    public let sampleCount: Int
    public let completedComparisons: Int
    public let socketSampleFailures: Int
    public let addressRefreshFailures: Int
    public let observedPhysicalInterfaces: [String]
    public let leakedSockets: [SocketLeakSample]
    public let routeTransitions: [String]
    public let dnsChanges: Int
    public let wakeEvents: Int

    public init(
        durationSeconds: Double,
        requestedSeconds: Int,
        interruptedEarly: Bool,
        sampleCount: Int = 0,
        completedComparisons: Int = 0,
        socketSampleFailures: Int = 0,
        addressRefreshFailures: Int = 0,
        observedPhysicalInterfaces: [String] = [],
        leakedSockets: [SocketLeakSample],
        routeTransitions: [String],
        dnsChanges: Int,
        wakeEvents: Int
    ) {
        self.durationSeconds = durationSeconds
        self.requestedSeconds = requestedSeconds
        self.interruptedEarly = interruptedEarly
        self.sampleCount = sampleCount
        self.completedComparisons = completedComparisons
        self.socketSampleFailures = socketSampleFailures
        self.addressRefreshFailures = addressRefreshFailures
        self.observedPhysicalInterfaces = observedPhysicalInterfaces
        self.leakedSockets = leakedSockets
        self.routeTransitions = routeTransitions
        self.dnsChanges = dnsChanges
        self.wakeEvents = wakeEvents
    }
}

public struct WakeTimelineEvent: Codable, Sendable, Equatable {
    public let elapsedMs: Int
    public let kind: String
    public let detail: String

    public init(elapsedMs: Int, kind: String, detail: String) {
        self.elapsedMs = elapsedMs
        self.kind = kind
        self.detail = detail
    }
}

public struct WakeTestResult: Codable, Sendable, Equatable {
    public let wakeDetected: Bool
    public let timedOut: Bool
    public let interrupted: Bool
    public let observedDurationMs: Int
    public let sampleCount: Int
    public let completedComparisons: Int
    public let egressOpenedAfterWake: Bool
    public let egressOpenedInterfaces: [String]
    public let unprobedPhysicalInterfaces: [String]
    public let observedPhysicalInterfaces: [String]
    public let routeFallbackWindowMs: Int?
    public let egressOpenWindowMs: Int?
    public let leakWindowMs: Int?
    public let tunnelReassertedMs: Int?
    public let leakedSockets: [SocketLeakSample]
    public let socketSampleFailures: Int
    public let routeSampleFailures: Int
    public let probeFailures: Int
    public let addressRefreshFailures: Int
    public let events: [WakeTimelineEvent]

    public init(
        wakeDetected: Bool,
        timedOut: Bool,
        interrupted: Bool,
        observedDurationMs: Int = 0,
        sampleCount: Int = 0,
        completedComparisons: Int = 0,
        egressOpenedAfterWake: Bool = false,
        egressOpenedInterfaces: [String] = [],
        unprobedPhysicalInterfaces: [String] = [],
        observedPhysicalInterfaces: [String] = [],
        routeFallbackWindowMs: Int? = nil,
        egressOpenWindowMs: Int? = nil,
        leakWindowMs: Int? = nil,
        tunnelReassertedMs: Int? = nil,
        leakedSockets: [SocketLeakSample] = [],
        socketSampleFailures: Int = 0,
        routeSampleFailures: Int = 0,
        probeFailures: Int = 0,
        addressRefreshFailures: Int = 0,
        events: [WakeTimelineEvent]
    ) {
        self.wakeDetected = wakeDetected
        self.timedOut = timedOut
        self.interrupted = interrupted
        self.observedDurationMs = observedDurationMs
        self.sampleCount = sampleCount
        self.completedComparisons = completedComparisons
        self.egressOpenedAfterWake = egressOpenedAfterWake
        self.egressOpenedInterfaces = egressOpenedInterfaces
        self.unprobedPhysicalInterfaces = unprobedPhysicalInterfaces
        self.observedPhysicalInterfaces = observedPhysicalInterfaces
        self.routeFallbackWindowMs = routeFallbackWindowMs
        self.egressOpenWindowMs = egressOpenWindowMs
        self.leakWindowMs = leakWindowMs ?? egressOpenWindowMs
        self.tunnelReassertedMs = tunnelReassertedMs
        self.leakedSockets = leakedSockets
        self.socketSampleFailures = socketSampleFailures
        self.routeSampleFailures = routeSampleFailures
        self.probeFailures = probeFailures
        self.addressRefreshFailures = addressRefreshFailures
        self.events = events
    }
}

public struct VerdictCounts: Codable, Sendable, Equatable {
    public let pass: Int
    public let fail: Int
    public let warn: Int
    public let skip: Int

    public init(checks: [CheckResult]) {
        self.pass = checks.filter { $0.verdict == .pass }.count
        self.fail = checks.filter { $0.verdict == .fail }.count
        self.warn = checks.filter { $0.verdict == .warn }.count
        self.skip = checks.filter { $0.verdict == .skip }.count
    }
}

public struct AuditReport: Codable, Sendable, Equatable {
    public let schemaVersion: Int
    public let tool: String
    public let version: String
    public let timestampISO8601: String
    public let host: HostInfo
    public let topology: TopologySnapshot
    public let checks: [CheckResult]
    public let watch: WatchSummary?
    public let wakeTest: WakeTestResult?
    public let counts: VerdictCounts
    public let exitCode: Int

    public init(
        timestampISO8601: String,
        host: HostInfo,
        topology: TopologySnapshot,
        checks: [CheckResult],
        watch: WatchSummary? = nil,
        wakeTest: WakeTestResult? = nil
    ) {
        self.schemaVersion = RouteVetMetadata.schemaVersion
        self.tool = RouteVetMetadata.toolName
        self.version = RouteVetMetadata.version
        self.timestampISO8601 = timestampISO8601
        self.host = host
        self.topology = topology
        self.checks = checks
        self.watch = watch
        self.wakeTest = wakeTest
        let counts = VerdictCounts(checks: checks)
        self.counts = counts
        if counts.fail > 0 {
            self.exitCode = 1
        } else if counts.warn > 0 {
            self.exitCode = 2
        } else {
            self.exitCode = 0
        }
    }
}
