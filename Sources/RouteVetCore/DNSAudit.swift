import Darwin
import Foundation

public struct DNSResolverBlock: Sendable, Equatable {
    public let number: Int
    public let scoped: Bool
    public let domain: String?
    public let interface: String?
    public let nameservers: [String]
    public let flags: [String]
    public let reach: String?
    public let isMDNS: Bool

    public var nonMulticastServers: [String] {
        guard isMDNS else { return nameservers }
        return nameservers.filter { server in
            let bare = server.split(separator: "%", maxSplits: 1).first.map { String($0).lowercased() } ?? ""
            return bare != "224.0.0.251" && bare != "ff02::fb"
        }
    }
}

public enum DNSProbeOutcome: Sendable, Equatable {
    case answered(rttMs: Int, rcode: UInt8)
    case connected(rttMs: Int)
    case connectFailed(reason: String)
    case localError(reason: String)
    case timedOut
    case skipped(reason: String)
}

public struct DNSProbeResult: Sendable, Equatable {
    public let transport: String
    public let interface: String
    public let server: String
    public let port: UInt16
    public let outcome: DNSProbeOutcome
}

public enum DNSAudit {
    public static func parseScutilDNS(_ text: String) -> [DNSResolverBlock] {
        var blocks: [DNSResolverBlock] = []
        var scoped = false
        var number: Int?
        var domain: String?
        var iface: String?
        var servers: [String] = []
        var flags: [String] = []
        var reach: String?
        var isMDNS = false

        func flush() {
            guard let num = number else { return }
            blocks.append(DNSResolverBlock(
                number: num,
                scoped: scoped,
                domain: domain,
                interface: iface,
                nameservers: servers,
                flags: flags,
                reach: reach,
                isMDNS: isMDNS
            ))
            number = nil
            domain = nil
            iface = nil
            servers = []
            flags = []
            reach = nil
            isMDNS = false
        }

        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line == "DNS configuration" {
                flush()
                scoped = false
            } else if line == "DNS configuration (for scoped queries)" {
                flush()
                scoped = true
            } else if line.hasPrefix("resolver #") {
                flush()
                number = Int(line.dropFirst("resolver #".count))
            } else if let sep = line.firstIndex(of: ":") {
                let key = line[..<sep].trimmingCharacters(in: .whitespaces)
                let val = line[line.index(after: sep)...].trimmingCharacters(in: .whitespaces)
                if key.hasPrefix("nameserver[") {
                    servers.append(val)
                } else if key == "domain" {
                    domain = val
                } else if key == "if_index" {
                    if let open = val.firstIndex(of: "("), val.hasSuffix(")") {
                        iface = String(val[val.index(after: open)..<val.index(before: val.endIndex)])
                    }
                } else if key == "flags" {
                    flags = val.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                } else if key == "reach" {
                    reach = val
                } else if key == "options" {
                    if val.split(whereSeparator: \.isWhitespace).contains("mdns") {
                        isMDNS = true
                    }
                }
            }
        }
        flush()
        return blocks
    }

    public static func encodeQName(_ domain: String) -> Data {
        var encoded = Data()
        for label in domain.split(separator: ".") where !label.isEmpty {
            let utf8 = Array(label.utf8)
            guard utf8.count <= 63 else { continue }
            encoded.append(UInt8(utf8.count))
            encoded.append(contentsOf: utf8)
        }
        encoded.append(0x00)
        return encoded
    }

    /// Encodes a minimal RFC 1035 standard A query (`RD=1`).
    public static func buildDNSQuery(id: UInt16, domain: String) -> Data {
        var packet = Data(capacity: 64)
        packet.append(UInt8((id >> 8) & 0xff))
        packet.append(UInt8(id & 0xff))
        packet.append(contentsOf: [0x01, 0x00]) // RD=1, opcode=0
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) // QDCOUNT=1
        packet.append(encodeQName(domain))
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN
        return packet
    }

    /// Validates an RFC 1035 response header and echoed question section (RFC 5452 §9.1 subset).
    public static func validateDNSReply(
        _ data: Data,
        expectedID: UInt16,
        expectedDomain: String = "example.com"
    ) -> (valid: Bool, rcode: UInt8) {
        guard data.count >= 12 else { return (false, 0) }
        let bytes = Array(data)
        let id = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        let qr = (bytes[2] & 0x80) != 0
        let opcode = (bytes[2] >> 3) & 0x0f
        let rcode = bytes[3] & 0x0f
        let qdCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard id == expectedID, qr, opcode == 0, qdCount >= 1 else {
            return (false, 0)
        }
        let expectedQuestion = Array(encodeQName(expectedDomain)) + [0x00, 0x01, 0x00, 0x01]
        guard bytes.count >= 12 + expectedQuestion.count else {
            return (false, 0)
        }
        let actualQuestion = bytes[12..<(12 + expectedQuestion.count)].map { byte -> UInt8 in
            (65...90).contains(byte) ? byte + 32 : byte
        }
        let normalizedExpected = expectedQuestion.map { byte -> UInt8 in
            (65...90).contains(byte) ? byte + 32 : byte
        }
        guard actualQuestion == normalizedExpected else {
            return (false, 0)
        }
        return (true, rcode)
    }

    public static func probeUDP53(interface: String, server: String, timeoutMs: Int = 1500) -> DNSProbeOutcome {
        let clampedTimeoutMs = min(max(50, timeoutMs), 5000)
        let ifIndex = if_nametoindex(interface)
        guard ifIndex != 0 else { return .localError(reason: "if_nametoindex failed") }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else {
            return .skipped(reason: "non-IPv4 server")
        }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .localError(reason: errnoLabel(errno)) }
        defer { close(fd) }

        var boundIdx = ifIndex
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &boundIdx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            return .localError(reason: "IP_BOUND_IF \(errnoLabel(errno))")
        }

        let queryDomain = "example.com"
        let queryID = UInt16.random(in: 1...UInt16.max)
        let payload = buildDNSQuery(id: queryID, domain: queryDomain)
        let startNs = DispatchTime.now().uptimeNanoseconds

        let sent = payload.withUnsafeBytes { raw in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == payload.count else {
            return .connectFailed(reason: errnoLabel(errno))
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let deadlineNs = startNs &+ UInt64(clampedTimeoutMs) * 1_000_000
        while true {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadlineNs else { return .timedOut }
            let remainingMs = Int32(max(1, Int((deadlineNs - nowNs + 999_999) / 1_000_000)))
            let polled = Darwin.poll(&pfd, 1, remainingMs)
            if polled == 0 { return .timedOut }
            if polled < 0 {
                if errno == EINTR { continue }
                return .localError(reason: errnoLabel(errno))
            }

            var recvBuf = [UInt8](repeating: 0, count: 512)
            var srcAddr = sockaddr_in()
            var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let received = recvBuf.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &srcAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &srcLen)
                    }
                }
            }
            guard received > 0 else { return .connectFailed(reason: errnoLabel(errno)) }
            guard srcAddr.sin_family == sa_family_t(AF_INET),
                  srcAddr.sin_addr.s_addr == addr.sin_addr.s_addr,
                  srcAddr.sin_port == addr.sin_port else {
                continue
            }
            let check = validateDNSReply(Data(recvBuf.prefix(received)), expectedID: queryID, expectedDomain: queryDomain)
            guard check.valid else { continue }
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000)
            return .answered(rttMs: elapsedMs, rcode: check.rcode)
        }
    }

    public static func probeTCPPort(interface: String, server: String, port: UInt16, timeoutMs: Int = 1500) -> DNSProbeOutcome {
        let clampedTimeoutMs = min(max(50, timeoutMs), 5000)
        let ifIndex = if_nametoindex(interface)
        guard ifIndex != 0 else { return .localError(reason: "if_nametoindex failed") }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else {
            return .skipped(reason: "non-IPv4 server")
        }

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return .localError(reason: errnoLabel(errno)) }
        defer { close(fd) }

        var boundIdx = ifIndex
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &boundIdx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            return .localError(reason: "IP_BOUND_IF \(errnoLabel(errno))")
        }
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            return .localError(reason: errnoLabel(errno))
        }

        let startNs = DispatchTime.now().uptimeNanoseconds
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 {
            let ms = Int((DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000)
            return .connected(rttMs: ms)
        }
        if errno != EINPROGRESS {
            return .connectFailed(reason: errnoLabel(errno))
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let polled = Darwin.poll(&pfd, 1, Int32(clampedTimeoutMs))
        if polled == 0 { return .timedOut }
        if polled < 0 { return .localError(reason: errnoLabel(errno)) }

        var soError: Int32 = 0
        var optLen = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &optLen) == 0 else {
            return .localError(reason: errnoLabel(errno))
        }
        if soError == 0 {
            let ms = Int((DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000)
            return .connected(rttMs: ms)
        }
        return .connectFailed(reason: errnoLabel(soError))
    }

    public static func errnoLabel(_ code: Int32) -> String {
        switch code {
        case EPERM: return "EPERM"
        case EACCES: return "EACCES"
        case EHOSTUNREACH: return "EHOSTUNREACH"
        case ENETUNREACH: return "ENETUNREACH"
        case ECONNREFUSED: return "ECONNREFUSED"
        case ETIMEDOUT: return "ETIMEDOUT"
        case ENETDOWN: return "ENETDOWN"
        default: return "errno=\(code)"
        }
    }

    public static func evaluateDNSCheck(
        topology: TopologySnapshot,
        resolvers: [DNSResolverBlock],
        resolverRoutes: [String: String] = [:],
        probes: [DNSProbeResult],
        mdnsPhysicalSockets: [SocketEntry],
        offline: Bool,
        showIPs: Bool
    ) -> CheckResult {
        var findings: [EvidenceItem] = []
        var hasFailure = false
        var hasWarning = false

        let pfConfirmsIPv4Block = topology.pfSummary?.enabled == true && topology.pfSummary?.physicalBlockIPv4Present == true
        let phys = topology.physicalInterface
        let primaries = resolvers.filter { !$0.scoped && $0.number == 1 }
        if let primary = primaries.first {
            let servers = primary.nonMulticastServers
            let outsideTunnelServers = servers.filter { server in
                if server == RouteVetMetadata.magicDNSIPv4 || server == RouteVetMetadata.magicDNSIPv6 {
                    return false
                }
                if let routeIface = resolverRoutes[server], RouteAudit.isTunnel(routeIface) {
                    return false
                }
                return true
            }
            let rendered = servers.map { AddressClassification.maskIP($0, showFull: showIPs) }.joined(separator: ", ")
            if topology.hasActiveEgressTunnel && !outsideTunnelServers.isEmpty {
                hasFailure = true
                let outsideText = outsideTunnelServers.map { AddressClassification.maskIP($0, showFull: showIPs) }.joined(separator: ", ")
                findings.append(EvidenceItem(
                    severity: .fail,
                    summary: "Global resolver #1 includes resolver(s) not confirmed inside a tunnel: \(outsideText)"
                ))
            } else if !servers.isEmpty {
                findings.append(EvidenceItem(
                    severity: topology.hasActiveEgressTunnel ? .pass : .warn,
                    summary: "Global resolver #1: \(rendered)"
                ))
                if !topology.hasActiveEgressTunnel { hasWarning = true }
            }
        }

        let scopedOnPhysical = resolvers.filter { $0.scoped && $0.interface == phys && !$0.nonMulticastServers.isEmpty }
        for block in scopedOnPhysical {
            let list = block.nonMulticastServers.map { AddressClassification.maskIP($0, showFull: showIPs) }.joined(separator: ", ")
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Scoped resolver on \(block.interface ?? "enN") lists \(list)"
            ))
            hasWarning = true
        }

        for sock in mdnsPhysicalSockets.prefix(3) {
            let foreign = AddressClassification.maskIP(sock.foreignIP, showFull: showIPs)
            findings.append(EvidenceItem(
                severity: topology.hasActiveEgressTunnel ? .fail : .warn,
                summary: "mDNSResponder (\(sock.pid)) holds socket with physical local address to \(foreign):\(sock.foreignPort) (\(sock.proto))"
            ))
            if topology.hasActiveEgressTunnel { hasFailure = true } else { hasWarning = true }
        }

        for probe in probes {
            let maskedServer = AddressClassification.maskIP(probe.server, showFull: showIPs)
            switch probe.outcome {
            case .answered(let rttMs, _):
                if topology.hasActiveEgressTunnel { hasFailure = true } else { hasWarning = true }
                findings.append(EvidenceItem(
                    severity: topology.hasActiveEgressTunnel ? .fail : .warn,
                    summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) query to \(maskedServer):\(probe.port) answered in \(rttMs)ms"
                ))
            case .connected(let rttMs):
                if topology.hasActiveEgressTunnel { hasFailure = true } else { hasWarning = true }
                findings.append(EvidenceItem(
                    severity: topology.hasActiveEgressTunnel ? .fail : .warn,
                    summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) port \(probe.port) on \(maskedServer) accepted TCP connect in \(rttMs)ms"
                ))
            case .connectFailed(let reason):
                if pfConfirmsIPv4Block {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) probe to \(maskedServer):\(probe.port) denied under active PF (\(reason))"
                    ))
                } else {
                    hasWarning = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) probe to \(maskedServer):\(probe.port) failed to connect (\(reason); PF block unconfirmed)"
                    ))
                }
            case .timedOut:
                if pfConfirmsIPv4Block {
                    findings.append(EvidenceItem(
                        severity: .pass,
                        summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) probe to \(maskedServer):\(probe.port) timed out under active PF"
                    ))
                } else {
                    hasWarning = true
                    findings.append(EvidenceItem(
                        severity: .warn,
                        summary: "IP_BOUND_IF(\(probe.interface)) \(probe.transport) probe to \(maskedServer):\(probe.port) timed out (does not prove a PF block without sudo --inspect-pf)"
                    ))
                }
            case .localError(let reason):
                hasWarning = true
                findings.append(EvidenceItem(
                    severity: .warn,
                    summary: "\(probe.transport) probe to \(maskedServer):\(probe.port) encountered local error (\(reason))"
                ))
            case .skipped(let reason):
                findings.append(EvidenceItem(
                    severity: .skip,
                    summary: "\(probe.transport) probe to \(maskedServer):\(probe.port) skipped (\(reason))"
                ))
            }
        }

        if offline && probes.isEmpty && !hasFailure {
            hasWarning = true
            findings.append(EvidenceItem(
                severity: .warn,
                summary: "Offline mode skipped active IP_BOUND_IF UDP/53 and TCP/853 DNS probes"
            ))
        }

        let verdict: Verdict = hasFailure ? .fail : (hasWarning ? .warn : .pass)
        let action: String? = hasFailure
            ? "Drop outbound TCP/UDP ports 53, 853, 5353, and 5355 outside the tunnel interface in PF."
            : (hasWarning ? "Run live (or with sudo --inspect-pf) while an egress tunnel is active to confirm DNS/DoT containment." : nil)

        return CheckResult(
            id: .dnsBypass,
            number: 3,
            title: "mDNSResponder & DNS Resolver Bypass",
            verdict: verdict,
            findings: findings,
            nextAction: action
        )
    }
}
