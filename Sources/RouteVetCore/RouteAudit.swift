import Darwin
import Foundation
import SystemConfiguration

public struct IPv4RouteEntry: Sendable, Equatable {
    public let destination: String
    public let gateway: String
    public let flags: String
    public let interface: String

    public var isScoped: Bool { flags.contains("I") }

    public init(destination: String, gateway: String, flags: String, interface: String) {
        self.destination = destination
        self.gateway = gateway
        self.flags = flags
        self.interface = interface
    }
}

public struct ParsedIPv4Table: Sendable, Equatable {
    public let physicalDefaultsUnscoped: [IPv4RouteEntry]
    public let physicalDefaultsScoped: [IPv4RouteEntry]
    public let tunnelDefaultsUnscoped: [IPv4RouteEntry]
    public let tunnelDefaultsScoped: [IPv4RouteEntry]
    public let splitTunnelRoutes: [IPv4RouteEntry]

    public var allPhysicalDefaults: [IPv4RouteEntry] {
        physicalDefaultsUnscoped + physicalDefaultsScoped
    }

    public var tunnelDefaults: [IPv4RouteEntry] {
        tunnelDefaultsUnscoped + tunnelDefaultsScoped
    }
}

public struct ParsedIPv6Table: Sendable, Equatable {
    public let physicalDefaultsUnscoped: [IPv4RouteEntry]
    public let physicalDefaultsScoped: [IPv4RouteEntry]
    public let tunnelDefaultsUnscoped: [IPv4RouteEntry]
    public let tunnelDefaultsScoped: [IPv4RouteEntry]
}

public struct RouteGetInfo: Sendable, Equatable {
    public let destination: String?
    public let gateway: String?
    public let mask: String?
    public let interface: String?
    public let flags: String?
}

public struct InterfaceAddresses: Sendable, Equatable {
    public let ipv4: [String]
    public let ipv6Global: [String]
    public let ipv6All: [String]
}

public struct InterfaceEgressProbe: Sendable, Equatable {
    public let interface: String
    public let outcome: EgressProbeOutcome

    public init(interface: String, outcome: EgressProbeOutcome) {
        self.interface = interface
        self.outcome = outcome
    }
}

public enum RouteAudit {
    public static func isTunnel(_ name: String) -> Bool {
        name.wholeMatch(of: /utun[0-9]{1,6}/) != nil
    }

    public static func isPhysical(_ name: String) -> Bool {
        name.wholeMatch(of: /en[0-9]{1,6}/) != nil
    }

    public static func parseIPv4RoutingTable(_ text: String) -> ParsedIPv4Table {
        var physUnscoped: [IPv4RouteEntry] = []
        var physScoped: [IPv4RouteEntry] = []
        var tunUnscoped: [IPv4RouteEntry] = []
        var tunScoped: [IPv4RouteEntry] = []
        var splitRoutes: [IPv4RouteEntry] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 4 else { continue }
            let entry = IPv4RouteEntry(destination: fields[0], gateway: fields[1], flags: fields[2], interface: fields[3])
            if entry.destination == "default" {
                if isPhysical(entry.interface) {
                    if entry.isScoped { physScoped.append(entry) } else { physUnscoped.append(entry) }
                } else if isTunnel(entry.interface) {
                    if entry.isScoped { tunScoped.append(entry) } else { tunUnscoped.append(entry) }
                }
            } else if isTunnel(entry.interface), ["0/1", "0.0.0.0/1", "128.0/1", "128.0.0.0/1"].contains(entry.destination) {
                splitRoutes.append(entry)
            }
        }
        return ParsedIPv4Table(
            physicalDefaultsUnscoped: physUnscoped,
            physicalDefaultsScoped: physScoped,
            tunnelDefaultsUnscoped: tunUnscoped,
            tunnelDefaultsScoped: tunScoped,
            splitTunnelRoutes: splitRoutes
        )
    }

    public static func parseIPv6RoutingTable(_ text: String) -> ParsedIPv6Table {
        var physUnscoped: [IPv4RouteEntry] = []
        var physScoped: [IPv4RouteEntry] = []
        var tunUnscoped: [IPv4RouteEntry] = []
        var tunScoped: [IPv4RouteEntry] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 4, fields[0] == "default" else { continue }
            let entry = IPv4RouteEntry(destination: fields[0], gateway: fields[1], flags: fields[2], interface: fields[3])
            if isPhysical(entry.interface) {
                if entry.isScoped { physScoped.append(entry) } else { physUnscoped.append(entry) }
            } else if isTunnel(entry.interface) {
                if entry.isScoped { tunScoped.append(entry) } else { tunUnscoped.append(entry) }
            }
        }
        return ParsedIPv6Table(
            physicalDefaultsUnscoped: physUnscoped,
            physicalDefaultsScoped: physScoped,
            tunnelDefaultsUnscoped: tunUnscoped,
            tunnelDefaultsScoped: tunScoped
        )
    }

    public static func parseRouteGet(_ text: String) -> RouteGetInfo? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("not in table"),
              !trimmed.contains("Network is unreachable") else { return nil }
        var fields: [String: String] = [:]
        for line in trimmed.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            fields[key] = value
        }
        return RouteGetInfo(
            destination: fields["destination"],
            gateway: fields["gateway"],
            mask: fields["mask"],
            interface: fields["interface"],
            flags: fields["flags"]
        )
    }

    public static func parseIfconfigAddresses(_ text: String, interface: String) -> InterfaceAddresses {
        var v4: [String] = []
        var v6All: [String] = []
        var v6Global: [String] = []
        for row in text.split(whereSeparator: \.isNewline) {
            let fields = row.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 2 else { continue }
            if fields[0] == "inet", AddressClassification.validIPv4(fields[1]) {
                if !v4.contains(fields[1]) { v4.append(fields[1]) }
            } else if fields[0] == "inet6" {
                let parts = fields[1].split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
                guard parts.count == 1 || (parts.count == 2 && parts[1] == interface),
                      let canonical = AddressClassification.canonicalIPv6(String(parts[0])) else { continue }
                if !v6All.contains(canonical) { v6All.append(canonical) }
                if let global = AddressClassification.publicGlobalIPv6(canonical), !v6Global.contains(global) {
                    v6Global.append(global)
                }
            }
        }
        return InterfaceAddresses(ipv4: v4, ipv6Global: v6Global, ipv6All: v6All)
    }

    public static func primaryPhysicalInterfaceFromDynamicStore() -> String? {
        for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
            if let dict = SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any],
               let name = dict["PrimaryInterface"] as? String,
               isPhysical(name) {
                return name
            }
        }
        return nil
    }

    public static func parseTunnelOwner(in ifconfigVerbose: String?) -> String? {
        guard let text = ifconfigVerbose else { return nil }
        let matches = text.split(whereSeparator: \.isNewline).compactMap { row in
            row.firstMatch(of: /(?i)(?:agent|process|owner)\s*[:=]\s*([A-Za-z0-9_.-]+)/)?.1
        }
        return Set(matches).count == 1 ? matches.first.map(String.init) : nil
    }

    public static func attributeTunnelProcess(_ interface: String, runner: any CommandRunning) -> String? {
        if let owner = libprocTunnelOwner(interface) {
            return owner
        }
        guard let res = try? runner.run("/sbin/ifconfig", ["-v", interface], timeout: 1),
              res.status == 0, !res.truncated else { return nil }
        return parseTunnelOwner(in: res.output)
    }

    private static func libprocTunnelOwner(_ interface: String) -> String? {
        guard isTunnel(interface),
              let index = UInt32(interface.dropFirst(4)),
              index < UInt32.max else { return nil }
        let unit = index + 1
        let capacity = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard capacity > 0, capacity <= 512 * 1024 else { return nil }
        var pids = [pid_t](repeating: 0, count: Int(capacity) / MemoryLayout<pid_t>.stride + 128)
        let used = pids.withUnsafeMutableBytes { bytes in
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, bytes.baseAddress, Int32(bytes.count))
        }
        guard used > 0, used < pids.count * MemoryLayout<pid_t>.stride else { return nil }
        var owners: [String] = []
        for pid in pids.prefix(Int(used) / MemoryLayout<pid_t>.stride) where pid > 0 {
            guard ownsUTunSocket(pid: pid, unit: unit) else { continue }
            var path = [UInt8](repeating: 0, count: Int(MAXPATHLEN) * 4)
            let len = proc_pidpath(pid, &path, UInt32(path.count))
            guard len > 0 else { continue }
            let exe = String(decoding: path.prefix(while: { $0 != 0 }), as: UTF8.self)
            owners.append(URL(fileURLWithPath: exe).lastPathComponent)
        }
        return Set(owners).count == 1 ? owners.first : nil
    }

    private static func ownsUTunSocket(pid: pid_t, unit: UInt32) -> Bool {
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0, size <= 1024 * 1024 else { return false }
        var fds = [proc_fdinfo](repeating: .init(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride + 16)
        let used = fds.withUnsafeMutableBytes { bytes in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, bytes.baseAddress, Int32(bytes.count))
        }
        guard used > 0 else { return false }
        return fds.prefix(Int(used) / MemoryLayout<proc_fdinfo>.stride).contains { entry in
            guard entry.proc_fdtype == PROX_FDTYPE_SOCKET else { return false }
            var socket = socket_fdinfo()
            let expected = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, entry.proc_fd, PROC_PIDFDSOCKETINFO, &socket, expected) == expected,
                  socket.psi.soi_kind == SOCKINFO_KERN_CTL else { return false }
            let control = socket.psi.soi_proto.pri_kern_ctl
            return control.kcsi_unit == unit && withUnsafeBytes(of: control.kcsi_name) {
                String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) == "com.apple.net.utun_control"
            }
        }
    }

    public struct PhysicalInterfaceSnapshot: Sendable, Equatable {
        public let interfaces: [String]
        public let ipv4Interfaces: [String]
        public let primaryInterface: String?
        public let addresses: Set<String>
        public let interfaceByAddress: [String: String]
        public let complete: Bool

        public init(
            interfaces: [String],
            ipv4Interfaces: [String],
            primaryInterface: String?,
            addresses: Set<String>,
            interfaceByAddress: [String: String] = [:],
            complete: Bool
        ) {
            self.interfaces = interfaces
            self.ipv4Interfaces = ipv4Interfaces
            self.primaryInterface = primaryInterface
            self.addresses = addresses
            self.interfaceByAddress = interfaceByAddress
            self.complete = complete
        }
    }

    public static func observeActivePhysicalInterfaces(
        runner: any CommandRunning,
        fallbackInterfaces: [String],
        primaryInterfaceProvider: () -> String? = primaryPhysicalInterfaceFromDynamicStore
    ) -> PhysicalInterfaceSnapshot {
        guard let listRes = try? runner.run("/sbin/ifconfig", ["-l"], timeout: 1),
              listRes.status == 0, !listRes.truncated else {
            return PhysicalInterfaceSnapshot(
                interfaces: fallbackInterfaces,
                ipv4Interfaces: fallbackInterfaces,
                primaryInterface: fallbackInterfaces.first,
                addresses: [],
                complete: false
            )
        }
        let discovered = listRes.output
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
            .filter(isPhysical)
        var interfaces: [String] = []
        for iface in discovered.prefix(16) where !interfaces.contains(iface) {
            interfaces.append(iface)
        }
        var complete = discovered.count <= 16

        var v4DefaultPhysical: [String] = []
        if let tableRes = try? runner.run("/usr/sbin/netstat", ["-rn", "-f", "inet"], timeout: 1),
           tableRes.status == 0, !tableRes.truncated {
            let parsedTable = parseIPv4RoutingTable(tableRes.output)
            for entry in parsedTable.physicalDefaultsUnscoped + parsedTable.physicalDefaultsScoped {
                if !v4DefaultPhysical.contains(entry.interface) {
                    v4DefaultPhysical.append(entry.interface)
                }
            }
        } else {
            complete = false
        }

        var collected = Set<String>()
        var interfaceByAddress: [String: String] = [:]
        var ipv4Capable: [String] = []
        for iface in interfaces {
            guard let res = try? runner.run("/sbin/ifconfig", [iface], timeout: 1),
                  res.status == 0, !res.truncated else {
                complete = false
                continue
            }
            let parsed = parseIfconfigAddresses(res.output, interface: iface)
            if !parsed.ipv4.isEmpty {
                ipv4Capable.append(iface)
            }
            for v4 in parsed.ipv4 {
                collected.insert(v4)
                interfaceByAddress[v4] = iface
            }
            for v6 in parsed.ipv6Global {
                let canon = AddressClassification.canonicalIP(v6)
                collected.insert(canon)
                interfaceByAddress[canon] = iface
            }
        }

        var orderedIPv4: [String] = []
        if let primary = primaryInterfaceProvider(), ipv4Capable.contains(primary) {
            orderedIPv4.append(primary)
        }
        for iface in v4DefaultPhysical where ipv4Capable.contains(iface) && !orderedIPv4.contains(iface) {
            orderedIPv4.append(iface)
        }
        for iface in ipv4Capable where !orderedIPv4.contains(iface) {
            orderedIPv4.append(iface)
        }

        return PhysicalInterfaceSnapshot(
            interfaces: interfaces,
            ipv4Interfaces: orderedIPv4,
            primaryInterface: orderedIPv4.first ?? interfaces.first,
            addresses: collected,
            interfaceByAddress: interfaceByAddress,
            complete: complete
        )
    }

    public static func readInterfaceAddresses(interfaces: [String], runner: any CommandRunning) -> (addresses: Set<String>, complete: Bool) {
        var collected = Set<String>()
        var complete = true
        for iface in interfaces {
            guard let res = try? runner.run("/sbin/ifconfig", [iface], timeout: 2),
                  res.status == 0, !res.truncated else {
                complete = false
                continue
            }
            let parsed = parseIfconfigAddresses(res.output, interface: iface)
            for v4 in parsed.ipv4 { collected.insert(v4) }
            for v6 in parsed.ipv6Global { collected.insert(AddressClassification.canonicalIP(v6)) }
        }
        return (collected, complete)
    }

    public static func observeTopology(
        runner: any CommandRunning,
        activeVPNs: [String],
        primaryInterfaceOverride: String? = nil,
        skipLibproc: Bool = false
    ) -> TopologySnapshot {
        observeTopologyWithAddressMap(
            runner: runner,
            activeVPNs: activeVPNs,
            primaryInterfaceOverride: primaryInterfaceOverride,
            skipLibproc: skipLibproc
        ).topology
    }

    public static func observeTopologyWithAddressMap(
        runner: any CommandRunning,
        activeVPNs: [String],
        primaryInterfaceOverride: String? = nil,
        skipLibproc: Bool = false
    ) -> (topology: TopologySnapshot, interfaceByAddress: [String: String]) {
        let v4TableRes = try? runner.run("/usr/sbin/netstat", ["-rn", "-f", "inet"], timeout: 2)
        let v6TableRes = try? runner.run("/usr/sbin/netstat", ["-rn", "-f", "inet6"], timeout: 2)
        let v4TableOK = (v4TableRes?.status == 0) && (v4TableRes?.truncated == false)
        let v6TableOK = (v6TableRes?.status == 0) && (v6TableRes?.truncated == false)
        let v4Table = parseIPv4RoutingTable(v4TableRes?.output ?? "")
        let v6Table = parseIPv6RoutingTable(v6TableRes?.output ?? "")

        var allPhysical: [String] = []
        for entry in v4Table.allPhysicalDefaults + v6Table.physicalDefaultsUnscoped + v6Table.physicalDefaultsScoped {
            if !allPhysical.contains(entry.interface) { allPhysical.append(entry.interface) }
        }
        let physicalIface = primaryInterfaceOverride
            ?? primaryPhysicalInterfaceFromDynamicStore()
            ?? allPhysical.first
        if let physicalIface, !allPhysical.contains(physicalIface) {
            allPhysical.insert(physicalIface, at: 0)
        }

        let publicLowerRes = try? runner.run("/sbin/route", ["-n", "get", "-inet", RouteVetMetadata.ipv4WitnessAddress], timeout: 2)
        let publicUpperRes = try? runner.run("/sbin/route", ["-n", "get", "-inet", RouteVetMetadata.ipv4UpperWitnessAddress], timeout: 2)
        let magicRes = try? runner.run("/sbin/route", ["-n", "get", "-inet", RouteVetMetadata.magicDNSIPv4], timeout: 2)
        let v6DefaultRes = try? runner.run("/sbin/route", ["-n", "get", "-inet6", "default"], timeout: 2)
        let v6WitnessRes = try? runner.run("/sbin/route", ["-n", "get", "-inet6", RouteVetMetadata.ipv6WitnessAddress], timeout: 2)

        let publicIface = (publicLowerRes?.status == 0 && publicLowerRes?.truncated == false)
            ? parseRouteGet(publicLowerRes?.output ?? "")?.interface : nil
        let publicUpperIface = (publicUpperRes?.status == 0 && publicUpperRes?.truncated == false)
            ? parseRouteGet(publicUpperRes?.output ?? "")?.interface : nil
        let magicIface = (magicRes?.status == 0 && magicRes?.truncated == false)
            ? parseRouteGet(magicRes?.output ?? "")?.interface : nil
        let v6DefaultIface = (v6DefaultRes?.status == 0 && v6DefaultRes?.truncated == false)
            ? parseRouteGet(v6DefaultRes?.output ?? "")?.interface : nil
        let v6WitnessIface = (v6WitnessRes?.status == 0 && v6WitnessRes?.truncated == false)
            ? parseRouteGet(v6WitnessRes?.output ?? "")?.interface : nil

        for extra in [v6WitnessIface, v6DefaultIface].compactMap({ $0 }) where isPhysical(extra) {
            if !allPhysical.contains(extra) { allPhysical.append(extra) }
        }

        var physicalIPv4: String?
        var physicalIPv4s: [String] = []
        var physicalGateway: String?
        var physicalIPv6: [String] = []
        var addressesCollected = !allPhysical.isEmpty
        var hasScopedV4 = false
        var hasUnscopedV4 = false
        let hasScopedV6OnPhys = !v6Table.physicalDefaultsScoped.isEmpty

        if let physicalIface {
            hasScopedV4 = v4Table.physicalDefaultsScoped.contains { $0.interface == physicalIface }
            hasUnscopedV4 = v4Table.physicalDefaultsUnscoped.contains { $0.interface == physicalIface }
            if let scopedRoute = try? runner.run("/sbin/route", ["-n", "get", "-inet", "-ifscope", physicalIface, "default"], timeout: 2),
               scopedRoute.status == 0, !scopedRoute.truncated,
               let info = parseRouteGet(scopedRoute.output) {
                physicalGateway = info.gateway
            }
            if physicalGateway == nil {
                physicalGateway = v4Table.allPhysicalDefaults.first(where: { $0.interface == physicalIface })?.gateway
            }
        }

        var interfaceByAddress: [String: String] = [:]
        var secondaryIPv4s: [String] = []
        var ipv6GlobalInterfaces: [String] = []
        let maxInspectedPhysicalInterfaces = 32
        if allPhysical.count > maxInspectedPhysicalInterfaces {
            addressesCollected = false
        }
        for iface in allPhysical.prefix(maxInspectedPhysicalInterfaces) {
            guard let ifconfig = try? runner.run("/sbin/ifconfig", [iface], timeout: 2),
                  ifconfig.status == 0, !ifconfig.truncated else {
                addressesCollected = false
                continue
            }
            let addrs = parseIfconfigAddresses(ifconfig.output, interface: iface)
            if iface == physicalIface {
                physicalIPv4 = addrs.ipv4.first
                physicalIPv4s = addrs.ipv4
            } else {
                for v4 in addrs.ipv4 where !secondaryIPv4s.contains(v4) {
                    secondaryIPv4s.append(v4)
                }
            }
            for v4 in addrs.ipv4 {
                if interfaceByAddress[v4] == nil {
                    interfaceByAddress[v4] = iface
                }
            }
            for v6 in addrs.ipv6Global {
                if !physicalIPv6.contains(v6) {
                    physicalIPv6.append(v6)
                }
                let canonical = AddressClassification.canonicalIP(v6)
                if interfaceByAddress[canonical] == nil {
                    interfaceByAddress[canonical] = iface
                }
                if !ipv6GlobalInterfaces.contains(iface) {
                    ipv6GlobalInterfaces.append(iface)
                }
            }
        }
        for v4 in secondaryIPv4s where !physicalIPv4s.contains(v4) {
            physicalIPv4s.append(v4)
        }

        var ipv6PhysicalInterfaces: [String] = []
        func appendIPv6Physical(_ iface: String?) {
            guard let iface, isPhysical(iface), !ipv6PhysicalInterfaces.contains(iface) else { return }
            ipv6PhysicalInterfaces.append(iface)
        }
        appendIPv6Physical(v6WitnessIface)
        appendIPv6Physical(v6DefaultIface)
        for iface in ipv6GlobalInterfaces { appendIPv6Physical(iface) }
        for entry in v6Table.physicalDefaultsScoped { appendIPv6Physical(entry.interface) }
        for entry in v6Table.physicalDefaultsUnscoped { appendIPv6Physical(entry.interface) }

        let publicLowerOK = (publicLowerRes?.status == 0) && (publicLowerRes?.truncated == false) && (publicIface != nil)
        let publicUpperOK = (publicUpperRes?.status == 0) && (publicUpperRes?.truncated == false) && (publicUpperIface != nil)
        let magicOK = routeLookupCompleted(magicRes, parsedInterface: magicIface)
        let v6DefaultOK = routeLookupCompleted(v6DefaultRes, parsedInterface: v6DefaultIface)
        let v6WitnessOK = routeLookupCompleted(v6WitnessRes, parsedInterface: v6WitnessIface)
        let routeCollectionComplete = v4TableOK && v6TableOK && publicLowerOK && publicUpperOK && magicOK && v6DefaultOK && v6WitnessOK
        let splitPrefix = v4Table.splitTunnelRoutes.first(where: { $0.interface == publicIface || $0.interface == publicUpperIface })?.destination

        // Collect all utun interfaces involved in effective default/split IPv4 or IPv6 routing.
        var activeTunnelIfaces = Set<String>()
        for candidate in [publicIface, publicUpperIface, magicIface, v6WitnessIface, v6DefaultIface].compactMap({ $0 }) where isTunnel(candidate) {
            activeTunnelIfaces.insert(candidate)
        }
        for entry in v4Table.splitTunnelRoutes + v4Table.tunnelDefaultsUnscoped + v6Table.tunnelDefaultsUnscoped {
            activeTunnelIfaces.insert(entry.interface)
        }

        var competing: [String] = []
        if let magicIface, isTunnel(magicIface) {
            competing = activeTunnelIfaces.filter { $0 != magicIface }.sorted()
        } else if activeTunnelIfaces.count > 1 {
            competing = activeTunnelIfaces.sorted()
        }

        var conflict: String?
        if let pub = publicIface, let dns = magicIface, pub != dns, isTunnel(pub), isTunnel(dns) {
            conflict = "Public witness \(RouteVetMetadata.ipv4WitnessAddress) routes via \(pub), while MagicDNS \(RouteVetMetadata.magicDNSIPv4) routes via \(dns)."
        } else if let pub = publicIface, let upper = publicUpperIface, pub != upper, (isTunnel(pub) || isTunnel(upper)) {
            conflict = "Split IPv4 egress conflict: \(RouteVetMetadata.ipv4WitnessAddress) routes via \(pub), while \(RouteVetMetadata.ipv4UpperWitnessAddress) routes via \(upper)."
        } else if !competing.isEmpty {
            let magicText = magicIface ?? "none"
            conflict = "Competing tunnel interface(s) detected (\(competing.joined(separator: ", "))) alongside MagicDNS interface \(magicText)."
        }

        var owner: String?
        let targetTunnel = [publicIface, publicUpperIface].compactMap({ $0 }).first(where: isTunnel)
        if let targetTunnel {
            if skipLibproc {
                let desc = (try? runner.run("/sbin/ifconfig", ["-v", targetTunnel], timeout: 1))?.output
                owner = parseTunnelOwner(in: desc)
            } else {
                owner = attributeTunnelProcess(targetTunnel, runner: runner)
            }
        }

        let snapshot = TopologySnapshot(
            physicalInterface: physicalIface,
            allPhysicalInterfaces: allPhysical,
            physicalIPv4: physicalIPv4,
            physicalIPv4Addresses: physicalIPv4s,
            physicalGateway: physicalGateway,
            physicalIPv6Addresses: physicalIPv6,
            physicalAddressesCollected: addressesCollected,
            hasScopedIPv4Default: hasScopedV4,
            hasUnscopedPhysicalIPv4Default: hasUnscopedV4,
            publicIPv4Interface: publicIface,
            publicIPv4UpperInterface: publicUpperIface,
            publicIPv4SplitPrefix: splitPrefix,
            magicDNSInterface: magicIface,
            ipv6DefaultInterface: v6DefaultIface,
            ipv6WitnessInterface: v6WitnessIface,
            ipv6PhysicalInterfaces: ipv6PhysicalInterfaces,
            hasScopedIPv6DefaultOnPhysical: hasScopedV6OnPhys,
            competingTunnelInterfaces: competing,
            routeCollectionComplete: routeCollectionComplete,
            tunnelOwnerProcess: owner,
            activeVPNs: activeVPNs,
            routeConflict: conflict
        )
        return (snapshot, interfaceByAddress)
    }

    private static func routeLookupCompleted(_ result: CommandResult?, parsedInterface: String?) -> Bool {
        guard let result, !result.truncated else { return false }
        if result.status == 0 && parsedInterface != nil { return true }
        let combined = result.output + "\n" + result.errorOutput
        return combined.contains("not in table") || combined.contains("Network is unreachable")
    }

    public static func evaluateIPv6Check(
        topology: TopologySnapshot,
        unscopedIPv6Probe: EgressProbeOutcome?,
        physicalIPv6Probe: EgressProbeOutcome? = nil,
        physicalIPv6Probes: [InterfaceEgressProbe] = [],
        unprobedIPv6Interfaces: [String] = [],
        offline: Bool,
        showIPs: Bool
    ) -> CheckResult {
        var findings: [EvidenceItem] = []
        let phys = topology.physicalInterface ?? "enN"
        let v6Phys = [topology.ipv6WitnessInterface, topology.ipv6DefaultInterface]
            .compactMap { $0 }
            .first(where: isPhysical)
            ?? topology.ipv6PhysicalInterfaces.first
            ?? phys
        let v6Scope = topology.allPhysicalInterfaces.isEmpty
            ? v6Phys
            : topology.allPhysicalInterfaces.joined(separator: ", ")
        let pfBlocksV6 = topology.pfSummary?.enabled == true && topology.pfSummary?.physicalBlockIPv6Present == true
        let hasGlobalV6 = !topology.physicalIPv6Addresses.isEmpty
        let v6RoutesViaPhysical = topology.ipv6WitnessInterface.map(isPhysical) == true
            || topology.ipv6DefaultInterface.map(isPhysical) == true
            || topology.hasScopedIPv6DefaultOnPhysical
        let effectivePhysicalProbes: [InterfaceEgressProbe] = !physicalIPv6Probes.isEmpty
            ? physicalIPv6Probes
            : (physicalIPv6Probe.map { [InterfaceEgressProbe(interface: v6Phys, outcome: $0)] } ?? [])

        if !topology.physicalAddressesCollected {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Could not read interface addresses on \(v6Scope); IPv6 exposure is unknown"
            ))
        }
        if hasGlobalV6 {
            let masked = topology.physicalIPv6Addresses.map { AddressClassification.maskIP($0, showFull: showIPs) }.joined(separator: ", ")
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Global unicast IPv6 (2000::/3) assigned on \(v6Scope): \(masked)"
            ))
        }
        if let witIface = topology.ipv6WitnessInterface {
            findings.append(EvidenceItem(
                severity: isPhysical(witIface) && topology.hasActiveEgressTunnel ? .warn : .pass,
                summary: "IPv6 witness route \(RouteVetMetadata.ipv6WitnessAddress) resolves via \(witIface)"
            ))
        }
        if topology.hasScopedIPv6DefaultOnPhysical {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Scoped IPv6 default route (RTF_IFSCOPE) present on \(v6Scope)"
            ))
        }
        if !unprobedIPv6Interfaces.isEmpty {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Additional eligible IPv6 interface(s) were not actively probed (probe cap reached): \(unprobedIPv6Interfaces.joined(separator: ", "))"
            ))
        }

        var reachableTunnelBypass = false
        for probe in effectivePhysicalProbes {
            if case .reachable(let ip, let rttMs) = probe.outcome {
                let masked = AddressClassification.maskIP(ip, showFull: showIPs)
                if topology.hasActiveEgressTunnel {
                    reachableTunnelBypass = true
                    findings.append(EvidenceItem(
                        severity: .fail,
                        summary: "Unprivileged probe bound to if!\(probe.interface) reached [\(RouteVetMetadata.ipv6WitnessAddress)]:443 (\(masked), \(rttMs)ms)"
                    ))
                } else {
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "Direct IPv6 egress on \(probe.interface) is reachable (\(masked), \(rttMs)ms); no active egress tunnel detected"
                    ))
                }
            }
        }
        if reachableTunnelBypass {
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .fail,
                findings: findings,
                nextAction: "Add a kernel PF quick drop rule for outbound inet6 on non-loopback interfaces."
            )
        }

        if topology.hasActiveEgressTunnel,
           let witIface = topology.ipv6WitnessInterface,
           isPhysical(witIface),
           case .reachable(let ip, let rttMs)? = unscopedIPv6Probe {
            let masked = AddressClassification.maskIP(ip, showFull: showIPs)
            findings.append(EvidenceItem(
                severity: .fail,
                summary: "Unscoped IPv6 traffic bypassed tunnel via \(witIface) (\(masked), \(rttMs)ms)"
            ))
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .fail,
                findings: findings,
                nextAction: "Block outbound IPv6 on \(witIface) in PF or route global IPv6 inside the tunnel."
            )
        }

        if pfBlocksV6 {
            findings.append(EvidenceItem(
                severity: .pass,
                summary: "Read-only PF inspection confirmed an active outbound inet6 block rule applicable to \(v6Scope)"
            ))
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .pass,
                findings: findings
            )
        }

        if !topology.physicalAddressesCollected {
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Inspect \(phys) addresses manually or re-run with sudo --inspect-pf."
            )
        }

        var hadConnectFailedOrTimedOut = false
        for probe in effectivePhysicalProbes {
            switch probe.outcome {
            case .connectFailed(let exitCode):
                hadConnectFailedOrTimedOut = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Unprivileged IPv6 probe bound to if!\(probe.interface) failed to connect (curl exit \(exitCode)); run sudo --inspect-pf to confirm an inet6 PF drop"
                ))
            case .timedOut(let exitCode):
                hadConnectFailedOrTimedOut = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Unprivileged IPv6 probe bound to if!\(probe.interface) timed out (curl exit \(exitCode); timeout alone does not prove a PF inet6 drop)"
                ))
            case .interfaceUnavailable(let exitCode):
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "Could not bind IPv6 probe to \(probe.interface) (curl exit \(exitCode))"
                ))
            case .skipped(let reason):
                findings.append(EvidenceItem(
                    severity: .skip,
                    summary: "IPv6 physical probe on \(probe.interface) skipped (\(reason))"
                ))
            case .error(let msg):
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "IPv6 physical probe on \(probe.interface) inconclusive: \(msg)"
                ))
            case .reachable:
                break
            }
        }
        if hadConnectFailedOrTimedOut {
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Re-run with sudo --inspect-pf to verify an active kernel PF inet6 drop rule."
            )
        }

        if hasGlobalV6 {
            let reason = offline
                ? "Offline mode skipped active IPv6 probes; global IPv6 is assigned on \(v6Scope) without a confirmed PF inet6 drop"
                : "Global IPv6 is assigned on \(v6Scope) without a confirmed kernel PF inet6 drop rule"
            findings.append(EvidenceItem(severity: .warn, summary: reason))
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Add a kernel PF inet6 drop rule or re-run with sudo --inspect-pf to confirm enforcement."
            )
        }

        if v6RoutesViaPhysical {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "No global IPv6 on \(v6Scope) right now, but a physical IPv6 route exists without a confirmed PF inet6 drop rule"
            ))
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Add a kernel PF inet6 drop rule if moving onto dual-stack networks."
            )
        }

        if !topology.routeCollectionComplete {
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "IPv6 routing evidence is incomplete (one or more route lookups failed or truncated); exposure cannot be ruled out"
            ))
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Re-run routevet or inspect IPv6 routes manually with netstat -rn -f inet6."
            )
        }

        if !unprobedIPv6Interfaces.isEmpty {
            return CheckResult(
                id: .ipv6Exposure,
                number: 2,
                title: "IPv6 Egress Exposure",
                verdict: .warn,
                findings: findings,
                nextAction: "Re-run with sudo --inspect-pf to confirm kernel PF inet6 coverage across all physical interfaces."
            )
        }

        findings.append(EvidenceItem(
            severity: .pass,
            summary: "No global IPv6 (2000::/3) or physical IPv6 route observed on \(v6Scope) right now (dual-stack networks may still expose IPv6 without a kernel PF inet6 drop rule)"
        ))
        return CheckResult(
            id: .ipv6Exposure,
            number: 2,
            title: "IPv6 Egress Exposure",
            verdict: .pass,
            findings: findings
        )
    }
}
