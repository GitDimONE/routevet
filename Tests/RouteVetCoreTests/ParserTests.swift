import XCTest
@testable import RouteVetCore

final class ParserTests: XCTestCase {
    func testIPv4RoutingTableSplitAndScopedRoutes() {
        let sample = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        0/1                link#42            UScg                utun4
        128.0/1            link#42            UScg                utun4
        default            192.168.50.1       UGScg                 en7
        default            link#41            UCSIg              utun12
        default            192.168.50.1       UGScIg                en0
        104.16.123.96/32   192.168.50.1       UGSc                  en7
        """
        let parsed = RouteAudit.parseIPv4RoutingTable(sample)
        XCTAssertEqual(parsed.splitTunnelRoutes.map(\.destination), ["0/1", "128.0/1"])
        XCTAssertEqual(parsed.splitTunnelRoutes.map(\.interface), ["utun4", "utun4"])
        XCTAssertEqual(parsed.physicalDefaultsUnscoped.map(\.interface), ["en7"])
        XCTAssertEqual(parsed.physicalDefaultsScoped.map(\.interface), ["en0"])
        XCTAssertEqual(parsed.tunnelDefaultsScoped.map(\.interface), ["utun12"])
    }

    func testIPv6RoutingTableScopedAndUnscoped() {
        let sample = """
        Destination                             Gateway                 Flags   Netif
        default                                 fe80::1%en0             UGcIg   en0
        default                                 fe80::%utun4            UGcg    utun4
        default                                 fe80::1%en7             UGcg    en7
        """
        let parsed = RouteAudit.parseIPv6RoutingTable(sample)
        XCTAssertEqual(parsed.physicalDefaultsScoped.map(\.interface), ["en0"])
        XCTAssertEqual(parsed.physicalDefaultsUnscoped.map(\.interface), ["en7"])
        XCTAssertEqual(parsed.tunnelDefaultsUnscoped.map(\.interface), ["utun4"])
    }

    func testRouteGetParsingAndNotInTable() {
        let ok = """
           route to: 104.16.123.96
        destination: default
               mask: 128.0.0.0
          interface: utun4
              flags: <UP,DONE,STATIC,PRCLONING,GLOBAL>
        """
        let info = RouteAudit.parseRouteGet(ok)
        XCTAssertEqual(info?.interface, "utun4")
        XCTAssertEqual(info?.mask, "128.0.0.0")
        XCTAssertNil(RouteAudit.parseRouteGet("route: writing to routing socket: not in table"))
        XCTAssertNil(RouteAudit.parseRouteGet("route: writing to routing socket: Network is unreachable"))
    }

    func testIfconfigAddressesParsingFiltersLinkLocalFromGlobal() {
        let sample = """
        en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
            inet6 fe80::1234:5678:9abc:def0%en0 prefixlen 64 secured scopeid 0xe
            inet6 2001:db8::1 prefixlen 64 autoconf
            inet6 2a01:4f8:c010:abcd::10 prefixlen 64 autoconf
            inet 192.168.50.39 netmask 0xffffff00 broadcast 192.168.50.255
        """
        let addrs = RouteAudit.parseIfconfigAddresses(sample, interface: "en0")
        XCTAssertEqual(addrs.ipv4, ["192.168.50.39"])
        XCTAssertEqual(addrs.ipv6Global, ["2a01:4f8:c010:abcd::10"])
        XCTAssertEqual(addrs.ipv6All.count, 3)
    }

    func testScutilDNSGlobalScopedAndMDNS() {
        let sample = """
        DNS configuration

        resolver #1
          search domain[0] : tail74ad3c.ts.net
          nameserver[0] : 100.100.100.100
          nameserver[1] : 8.8.4.4
          flags    : Supplemental, Request A records
          reach    : 0x00000002 (Reachable)

        resolver #2
          domain   : local
          options  : mdns
          nameserver[0] : 224.0.0.251

        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 192.168.50.1
          nameserver[1] : fe80::1%en7
          if_index : 18 (en7)
          flags    : Scoped, Request A records
          reach    : 0x00000002 (Reachable)
        """
        let blocks = DNSAudit.parseScutilDNS(sample)
        XCTAssertEqual(blocks.count, 3)
        XCTAssertEqual(blocks[0].scoped, false)
        XCTAssertEqual(blocks[0].nameservers, ["100.100.100.100", "8.8.4.4"])
        XCTAssertTrue(blocks[1].isMDNS)
        XCTAssertTrue(blocks[1].nonMulticastServers.isEmpty)
        XCTAssertEqual(blocks[2].scoped, true)
        XCTAssertEqual(blocks[2].interface, "en7")
        XCTAssertEqual(blocks[2].nonMulticastServers, ["192.168.50.1", "fe80::1%en7"])
    }

    func testScutilNCListParser() {
        let sample = """
        Available network connection services in the current set (*=enabled):
        * (Connected)      3C6B3E2B-0A95-46D5-8C7D-FF458C4EE1D5 VPN (io.tailscale.ipn.macsys) "Tailscale"                      [VPN:io.tailscale.ipn.macsys]
        * (Reasserting)    11111111-2222-3333-4444-555555555555 VPN (io.tailscale.ipn.macos) "Tailscale"
        * (Connected)      AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE VPN (net.mullvad.vpn) "Mullvad VPN"
        * (Disconnected)   99999999-8888-7777-6666-555555555555 VPN (com.example.vpn) "Ignored"
        """
        XCTAssertEqual(
            TailscaleAudit.parseActiveVPNNames(in: sample),
            ["Tailscale", "Tailscale (Reasserting)", "Mullvad VPN"]
        )
    }

    func testNetstatANVLMultiWordProcessDuplicateKeysAndTransientWatch() {
        let tcp = """
        Proto Recv-Q Send-Q  Local Address                                 Foreign Address                               (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state
        tcp4       0      0  192.168.50.39.54713                           1.2.3.4.443                                   ESTABLISHED         4130         1500  131072  131768 T3 Code (Nightly:44217  00102
        tcp4       0      0  192.168.50.39.54713                           1.2.3.4.443                                   ESTABLISHED         4130         1600  131072  131768 T3 Code (Nightly:44217  00102
        tcp4       0      0  192.168.50.39.54802                           8.8.8.8.443                                   ESTABLISHED          100          200  131072  131768 io.tailscale.ipn:412    00002
        tcp6       0      0  2a01:4f8:c010:1234::2.55555                   2606:4700::6810:7b60.443                      ESTABLISHED            0          100  131072  131768          apsd:112       00102
        """
        let tcpMid = """
        tcp4       0      0  192.168.50.39.54713                           1.2.3.4.443                                   ESTABLISHED         4130         2600  131072  131768 T3 Code (Nightly:44217  00102
        tcp4       0      0  192.168.50.39.54802                           8.8.8.8.443                                   ESTABLISHED          100          700  131072  131768 io.tailscale.ipn:412    00002
        tcp6       0      0  2a01:4f8:c010:1234::2.55555                   2606:4700::6810:7b60.443                      ESTABLISHED            0          600  131072  131768          apsd:112       00102
        """
        let tcpEnd = """
        tcp4       0      0  192.168.50.39.54802                           8.8.8.8.443                                   ESTABLISHED          100          900  131072  131768 io.tailscale.ipn:412    00002
        """
        let udp = """
        udp4       0      0  192.168.50.39.61234                           1.1.1.1.53                                                         120          640  786896    9216    mDNSResponder:532    00100
        udp4       0      0  *.5353                                        *.*                                                             571964     16725790  786896    9216    mDNSResponder:532    00100
        """
        let before = BypassProbes.parseNetstatSockets(tcp, protocolKind: "tcp")
        let mid = BypassProbes.parseNetstatSockets(tcpMid, protocolKind: "tcp")
        let end = BypassProbes.parseNetstatSockets(tcpEnd, protocolKind: "tcp")
        let udpEntries = BypassProbes.parseNetstatSockets(udp, protocolKind: "udp")

        XCTAssertEqual(before.count, 4)
        XCTAssertEqual(before[0].processName, "T3 Code (Nightly")
        XCTAssertEqual(before[0].pid, 44217)
        XCTAssertEqual(before[3].localIP, "2a01:4f8:c010:1234::2")
        XCTAssertEqual(udpEntries.count, 1)
        XCTAssertEqual(udpEntries[0].processName, "mDNSResponder")
        XCTAssertEqual(udpEntries[0].pid, 532)
        XCTAssertEqual(BypassProbes.physicalMDNSSockets(in: udpEntries, physicalIPs: ["192.168.50.39"]).count, 1)

        // Accumulate across consecutive samples (before -> mid -> end).
        // Even though T3 Code and apsd closed before `end`, their transient tx deltas must be preserved!
        var cumulative: [String: SocketLeakSample] = [:]
        WakeMonitor.accumulateLeaks(
            cumulative: &cumulative,
            previous: before,
            current: mid,
            physicalIPs: ["192.168.50.39", "2a01:4f8:c010:1234::2"],
            showIPs: false
        )
        WakeMonitor.accumulateLeaks(
            cumulative: &cumulative,
            previous: mid,
            current: end,
            physicalIPs: ["192.168.50.39", "2a01:4f8:c010:1234::2"],
            showIPs: false
        )
        let values = Array(cumulative.values)
        XCTAssertEqual(values.count, 3)
        let t3 = values.first { $0.pid == 44217 }
        XCTAssertEqual(t3?.deltaTxBytes, 1000)
        XCTAssertEqual(t3?.foreignAddress, "1.2.3.x")
        let apsd = values.first { $0.pid == 112 }
        XCTAssertEqual(apsd?.deltaTxBytes, 500)
        XCTAssertEqual(apsd?.localAddress, "2a01:4f8:c010:1234::2")
        let ts = values.first { $0.pid == 412 }
        XCTAssertEqual(ts?.deltaTxBytes, 700)
        XCTAssertEqual(ts?.isTunnelTransport, true)
    }

    func testPmsetParser() {
        let sample = """
        System-wide power settings:
         standby              0
         powernap             1
         networkoversleep     1
         tcpkeepalive         1
         womp                 0
         hibernatemode        3
        """
        let pmset = PmsetSettings.parse(sample)
        XCTAssertEqual(pmset.powerNap, 1)
        XCTAssertEqual(pmset.tcpKeepAlive, 1)
        XCTAssertEqual(pmset.networkOverSleep, 1)
        XCTAssertEqual(pmset.womp, 0)
        XCTAssertEqual(pmset.riskFlags, ["powernap=1", "tcpkeepalive=1", "networkoversleep=1"])
    }

    func testPFAuditParsersAndBroadRuleApplicability() {
        XCTAssertEqual(PFAudit.parseEnabled("Status: Enabled for 0 days\n"), true)
        XCTAssertEqual(PFAudit.parseEnabled("Status: Disabled\n"), false)
        XCTAssertNil(PFAudit.parseEnabled("pfctl: Permission denied\n"))

        let compat = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
        let preceded = "block drop out quick inet6 all\nanchor \"com.apple/*\" all\n"
        XCTAssertEqual(PFAudit.parseFilterHookState(compat), .compatible)
        XCTAssertEqual(PFAudit.parseFilterHookState(preceded), .precededByFilterRule)
        XCTAssertEqual(PFAudit.parseFilterHookState("pass all\n"), .missing)

        // Narrow/wrong-interface/wrong-direction rules must NOT count as broad outbound blocks.
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick on utun4 inet6 all", family: "inet6", physicalInterface: "en0", skippedInterfaces: []))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick inet6 proto tcp from any to 1.2.3.4 port 443", family: "inet6", physicalInterface: "en0", skippedInterfaces: []))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(rules: "block drop in quick on en0 inet all", family: "inet", physicalInterface: "en0", skippedInterfaces: []))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick on en0 inet all", family: "inet", physicalInterface: "en0", skippedInterfaces: ["en0"]))
        XCTAssertTrue(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick on en0 inet all label \"vesper.block-direct\"", family: "inet", physicalInterface: "en0", skippedInterfaces: []))
        XCTAssertTrue(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick inet6 all", family: "inet6", physicalInterface: "en0", skippedInterfaces: []))
        XCTAssertTrue(PFAudit.hasApplicableOutboundBlock(rules: "block drop out quick all", family: "inet", physicalInterface: "en0", skippedInterfaces: []))

        // Rule-order semantics: preceding broad pass quick or later overriding pass defeats enforcement.
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "block drop out on en0 inet all\npass out on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on en0 inet all\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertTrue(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on lo0 all no state\npass out quick on en0 inet from any to any user 0 flags any no state\nblock drop out quick inet6 all\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "block drop out on en0 inet all\npass out on en0 inet proto tcp from any to any port = 443\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on en0 inet from any to any user = root no state\npass out quick on en0 inet proto udp from any to 192.168.1.1 port 53\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on !lo0 inet all\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertFalse(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on { en0 en1 } inet all\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))
        XCTAssertTrue(PFAudit.hasApplicableOutboundBlock(
            rules: "pass out quick on { lo0 utun4 } all\nblock drop out quick on en0 inet all\n",
            family: "inet",
            physicalInterface: "en0",
            skippedInterfaces: []
        ))

        let topAnchors = "  com.apple\n  com.apple/250.ApplicationFirewall\n"
        XCTAssertEqual(PFAudit.parseAnchorNames(topAnchors), ["com.apple", "com.apple/250.ApplicationFirewall"])
        let appleSub = "  000.local.vesper.macos\n  com.apple/250.ApplicationFirewall\n  000.local.vesper.macos\n"
        XCTAssertEqual(
            PFAudit.parseAnchorNames(appleSub, prefix: "com.apple"),
            ["com.apple/000.local.vesper.macos", "com.apple/250.ApplicationFirewall"]
        )

        let states = """
        en0 tcp 192.168.50.39:51234 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED
        all tcp 192.168.50.39:51236 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED
        utun4 tcp 100.64.0.2:51235 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED
        lo0 tcp 127.0.0.1:8080 -> 127.0.0.1:50000 ESTABLISHED:ESTABLISHED
        """
        let counts = PFAudit.parseStateCounts(states, physicalInterface: "en0", tunnelInterface: "utun4")
        XCTAssertEqual(counts.physical, 1)
        XCTAssertEqual(counts.global, 1)
    }

    func testTailscalePrefsParser() {
        let json = #"{"CorpDNS": true, "ExitNodeAllowLANAccess": false, "ExitNodeID": "n123", "ExitNodeIP": ""}"#
        let prefs = TailscaleAudit.parsePrefs(Data(json.utf8))
        XCTAssertEqual(prefs?.corpDNS, true)
        XCTAssertEqual(prefs?.exitNodeAllowLANAccess, false)
        XCTAssertEqual(prefs?.exitNodeID, "n123")
    }
}
