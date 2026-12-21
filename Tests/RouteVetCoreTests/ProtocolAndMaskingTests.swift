import XCTest
@testable import RouteVetCore

final class ProtocolAndMaskingTests: XCTestCase {
    func testDNSQueryEncodingAndStrictReplyValidation() {
        let packet = DNSAudit.buildDNSQuery(id: 0x1234, domain: "example.com")
        let bytes = Array(packet)
        XCTAssertEqual(bytes[0], 0x12)
        XCTAssertEqual(bytes[1], 0x34)
        XCTAssertEqual(bytes[2], 0x01) // RD=1
        XCTAssertEqual(bytes[5], 0x01) // QDCOUNT=1
        XCTAssertEqual(bytes.last, 0x01) // QCLASS=IN

        // Valid response echoing question section with ID=0x1234, QR=1, opcode=0, QDCOUNT=1
        let qname = Array(DNSAudit.encodeQName("example.com"))
        let validReply = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] + qname + [0, 1, 0, 1])
        let res = DNSAudit.validateDNSReply(validReply, expectedID: 0x1234, expectedDomain: "example.com")
        XCTAssertTrue(res.valid)
        XCTAssertEqual(res.rcode, 0)

        // Header-only reply with missing question section must be rejected (RFC 5452 §9.1).
        let headerOnly = Data([0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0])
        XCTAssertFalse(DNSAudit.validateDNSReply(headerOnly, expectedID: 0x1234, expectedDomain: "example.com").valid)

        // Wrong transaction ID
        XCTAssertFalse(DNSAudit.validateDNSReply(validReply, expectedID: 0x9999, expectedDomain: "example.com").valid)
        // Wrong domain echoed
        XCTAssertFalse(DNSAudit.validateDNSReply(validReply, expectedID: 0x1234, expectedDomain: "other.example").valid)
        // Non-zero opcode
        let badOpcode = Data([0x12, 0x34, 0x89, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] + qname + [0, 1, 0, 1])
        XCTAssertFalse(DNSAudit.validateDNSReply(badOpcode, expectedID: 0x1234, expectedDomain: "example.com").valid)
        // QR=0 (query, not reply)
        let queryHeader = Data([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0] + qname + [0, 1, 0, 1])
        XCTAssertFalse(DNSAudit.validateDNSReply(queryHeader, expectedID: 0x1234, expectedDomain: "example.com").valid)
        // Truncated packet
        XCTAssertFalse(DNSAudit.validateDNSReply(Data([0x12, 0x34, 0x81]), expectedID: 0x1234, expectedDomain: "example.com").valid)
    }

    func testAddressClassificationAndWholeTextMasking() {
        XCTAssertTrue(IPv4Prefix.isPublic("1.2.3.4"))
        XCTAssertFalse(IPv4Prefix.isPublic("192.168.1.1"))
        XCTAssertFalse(IPv4Prefix.isPublic("100.100.100.100"))
        XCTAssertFalse(IPv4Prefix.isPublic("198.51.100.1"))
        XCTAssertTrue(IPv4Prefix.isTailnet("100.96.249.236"))
        XCTAssertFalse(IPv4Prefix.isTailnet("8.8.8.8"))

        XCTAssertEqual(AddressClassification.publicGlobalIPv6("2a01:4f8:c010:1234::1"), "2a01:4f8:c010:1234::1")
        XCTAssertNil(AddressClassification.publicGlobalIPv6("fe80::1"))
        XCTAssertNil(AddressClassification.publicGlobalIPv6("2001:db8::1"))
        XCTAssertNil(AddressClassification.publicGlobalIPv6("fd7a:115c:a1e0::53"))

        XCTAssertEqual(AddressClassification.maskIP("88.198.45.19", showFull: false), "88.198.45.x")
        XCTAssertEqual(AddressClassification.maskIP("88.198.45.19", showFull: true), "88.198.45.19")
        XCTAssertEqual(AddressClassification.maskIP("2a01:4f8:c010:1234::1", showFull: false), "2a01:4f8:c010::x")
        XCTAssertEqual(AddressClassification.maskIP("2a01:4f8:c010:1234::1", showFull: true), "2a01:4f8:c010:1234::1")

        let text = "Observed 88.198.45.19 and 2a01:4f8:c010:1234::2 at 00:18:29 via 192.168.1.1 and 104.16.123.96"
        let maskedText = AddressClassification.maskIPsInText(text, showFull: false)
        XCTAssertFalse(maskedText.contains("88.198.45.19"))
        XCTAssertFalse(maskedText.contains("2a01:4f8:c010:1234::2"))
        XCTAssertTrue(maskedText.contains("88.198.45.x"))
        XCTAssertTrue(maskedText.contains("2a01:4f8:c010::x"))
        XCTAssertTrue(maskedText.contains("00:18:29"))
        XCTAssertTrue(maskedText.contains("192.168.1.1"))
        XCTAssertTrue(maskedText.contains("104.16.123.96"))

        // Trailing sentence punctuation and dotted ports mask public IPv4 while non-port/6-part/3-part/special versions stay intact.
        XCTAssertEqual(
            AddressClassification.maskIPsInText("Exit node failed connecting to 49.12.10.22.", showFull: false),
            "Exit node failed connecting to 49.12.10.x."
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("1.2.3.4.5", showFull: false),
            "1.2.3.x.5"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("Version token 1.2.3.4.99999 remains untouched.", showFull: false),
            "Version token 1.2.3.4.99999 remains untouched."
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("OID 1.3.6.1.4.1 remains untouched.", showFull: false),
            "OID 1.3.6.1.4.1 remains untouched."
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("Version token 0.1.2.3.4 remains untouched.", showFull: false),
            "Version token 0.1.2.3.4 remains untouched."
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("macOS 15.4.1", showFull: false),
            "macOS 15.4.1"
        )
        for port in 0...255 {
            let input = "8.8.8.8.\(port)"
            let expected = "8.8.8.x.\(port)"
            let once = AddressClassification.maskIPsInText(input, showFull: false)
            XCTAssertEqual(once, expected, "Low-port sweep failed for \(input)")
            XCTAssertEqual(AddressClassification.maskIPsInText(once, showFull: false), expected, "Idempotency failed for \(once)")
        }

        // IPv6 boundary, 8-colon, IPv4-embedded, and port-suffixed edge cases.
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn:2606:4700:4700::1111", showFull: false),
            "vpn:2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("web:2606:4700:4700::1111", showFull: false),
            "web:2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700::1111:foo", showFull: false),
            "2606:4700:4700::xoo"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700::1111:zoo", showFull: false),
            "2606:4700:4700::x:zoo"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2a00:1450:4001:820:1:2:3::", showFull: false),
            "2a00:1450:4001::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2a01:4f8:c010:1234::88.198.45.19", showFull: false),
            "2a01:4f8:c010::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2a01:4f8:c010:1234:5678:9abc:def0:1234:443", showFull: false),
            "2a01:4f8:c010::x:443"
        )
        for intact in ["00:18:29", "fd7a:115c:a1e0::53", "fe80::1", "2001:db8::1", "::1", "ff02::1", "2606:4700::6810:7b60"] {
            XCTAssertEqual(AddressClassification.maskIPsInText(intact, showFull: false), intact)
        }
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn_2606:4700:4700::1111", showFull: false),
            "vpn_2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn_2606:4700:4700::1111_end", showFull: false),
            "vpn_2606:4700:4700::x_end"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("dc:2606:4700:4700::1111", showFull: false),
            "dc:2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("a:b:2606:4700:4700::1111", showFull: false),
            "a:b:2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("dc:2a01:4f8:c010:1234:5678:9abc:def0:1234:443", showFull: false),
            "dc:2a01:4f8:c010::x:443"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn2606:4700:4700::1111", showFull: false),
            "vpn2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("wfd7a:2606:4700:4700::1111", showFull: false),
            "wfd7a:2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700:1:2:3:4:1111xyz", showFull: false),
            "2606:4700:4700::xxyz"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700:1:2:3:4:1111:foo", showFull: false),
            "2606:4700:4700::x:foo"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("office2606:4700:4700::1111", showFull: false),
            "office2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("web2606:4700:4700::1111", showFull: false),
            "web2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn2606:4700:4700::1111corp", showFull: false),
            "vpn2606:4700:4700::xcorp"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("office2606:4700:4700::1111corp", showFull: false),
            "office2606:4700:4700::xcorp"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("cafe2606:4700:4700::1111dead", showFull: false),
            "cafe2606:4700:4700::xdead"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn::2606:4700:4700::1111", showFull: false),
            "vpn::2606:4700:4700::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("peer::2a01:4f8:c010:1234::abcd", showFull: false),
            "peer::2a01:4f8:c010::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn::2606:4700:4700::1111::prod", showFull: false),
            "vpn::2606:4700:4700::x::prod"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("peer::2a01:4f8:c010:1234::abcd::prod", showFull: false),
            "peer::2a01:4f8:c010::x::prod"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("vpn::2606:4700:4700::1111::cafe", showFull: false),
            "vpn::2606:4700:4700::x::cafe"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700::1111::2a01:4f8:c010:1234::abcd", showFull: false),
            "2606:4700:4700::x::2a01:4f8:c010::x"
        )
        XCTAssertEqual(
            AddressClassification.maskIPsInText("2606:4700:4700::1111:54321", showFull: false),
            "2606:4700:4700::x:54321"
        )
        // Round-8 masking bypasses and witness/non-public priority checks.
        let round8Cases: [(String, String)] = [
            ("vpn::2a01:4f8:c010:1234::::prod", "vpn::2a01:4f8:c010::x::prod"),
            ("vpn::2a01:4f8:c010:1234:::prod", "vpn::2a01:4f8:c010::x:prod"),
            ("vpn::2606:4700::6810:7b60:abcdx", "vpn::2606:4700:0::xx"),
            ("vpn::2606:4700::6810:7b60:1111corp", "vpn::2606:4700:0::xcorp"),
            ("2606:4700::6810:7b60::2a01:4f8:c010:1234::abcd", "2606:4700::6810:7b60::2a01:4f8:c010::x"),
            ("2606:4700::6810:7b60", "2606:4700::6810:7b60"),
            ("[2606:4700::6810:7b60]:443", "[2606:4700::6810:7b60]:443"),
            ("vpn::2001:db8:2606:4700:4700::1::prod", "vpn::2001:db8:2606:4700:4700::x::prod"),
            ("2001:db8:2606:4700:4700::1", "2001:db8:2606:4700:4700::1"),
            ("vpn::2001:db8::2a01:4f8:c010:1234::abcd::prod", "vpn::2001:db8::2a01:4f8:c010::x::prod"),
            ("vpn::2606:4700::6810:7b60:1234:abcdx", "vpn::2606:4700:0::xx"),
            ("vpn::2a01:4f8:c010:1234::abcd\u{0301}", "vpn::2a01:4f8:c010::x\u{0301}"),
            ("vpn::2a01:4f8:c010:1234::\u{0301}", "vpn::2a01:4f8:c010::x\u{0301}"),
            ("vpn::2a01:4f8:c010:1234:1:2:3:abcd.1.2.3", "vpn::2a01:4f8:c010::x.1.2.3"),
            ("vpn::2a01:4f8:c010:1234::1111dead.1.2.3", "vpn::2a01:4f8:c010::xdead.1.2.3"),
            ("vpn::2a01:4f8:c010:1234::abcd.88.198.45.19", "vpn::2a01:4f8:c010::x.88.198.45.x"),
            ("vpn::2606:4700:0:0:0:0:6810:7b60:2606:4700:4700::1111", "vpn::2606:4700:0:0:0:0:6810:7b60:2606:4700:4700::x"),
            ("2a01:4f8:c010:1234:1:2:3:4:2606:4700:4700::1111", "2a01:4f8:c010::x:2606:4700:4700::x"),
            ("vpn-1.2.3.2606:4700:4700::1111", "vpn-1.2.3.2606:4700:4700::x"),
            ("vpn::2606:4700::6810:7b60.1.2.2606:4700:4700::1111", "vpn::2606:4700::6810:7b60.1.2.2606:4700:4700::x"),
            ("vpn::2a01:4f8:c010:1234:1::abcd:2606:4700:4700:1111:2222:3333:4444:5555", "vpn::2a01:4f8:c010::x"),
            ("vpn::2a01::1:2606:4700:4700:1111:2222:3333:4444:5555", "vpn::2a01:0:0::x"),
            ("vpn::2a01:4f8:c010:1234::2606:4700:4700:1111:2222:3333:4444:5555", "vpn::2a01:4f8:c010::x"),
            ("vpn::2606:4700::6810:7b60:2606:4700:4700:1111:2222:3333:4444:5555", "vpn::2606:4700:0::x"),
            ("2a01:4f8:c010:1234::88.198.45.19.extra", "2a01:4f8:c010::x.extra"),
            ("2a01:4f8:c010:1234::2606:4700:4700", "2a01:4f8:c010::x"),
            ("2a01:4f8:c010:2606:4700:4700::1111", "2a01:4f8:c010::x"),
            ("fe80::2606:4700:4700:1111", "fe80::2606:4700:4700:1111"),
            ("2001:db8:2606:4700:4700::1.", "2001:db8:2606:4700:4700::1."),
            ("vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.13corp", "vpn-2a01:4f8:c010::xcorp"),
            ("vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.13dead", "vpn-2a01:4f8:c010::xdead"),
            ("2a01:4f8:c010:1234::88.198.45.19c.extra", "2a01:4f8:c010::xc.extra"),
            ("vpn::2a01:4f8:c010:1234:1:2::2222:2606:4700:4700:1111:2222:3333:4444:abcd", "vpn::2a01:4f8:c010::x"),
            ("vpn::2a01:4f8:c010:1234::2222:2606:4700:4700:1111:2222:3333:4444:abcd", "vpn::2a01:4f8:c010::x"),
            ("vpn::2a01:4f8:c010:1234::abcd:2606:4700:3333:1111:eeee::abcd", "vpn::2a01:4f8:c010::x"),
            ("vpn::2a01:4f8:c010:1234::2606:4700:3333:1111:eeee::abcd", "vpn::2a01:4f8:c010::x"),
            ("2a01:4f8:c010::1:2bad:dead:beef:2606:4700:4700::1111", "2a01:4f8:c010::x"),
            ("2a01:4f8:c010::1:2bad:dead:beef:2606:4700:4700::1111:3a01:4f8:c010:1111:2222:3333:4444:5555", "2a01:4f8:c010::x"),
            ("2a01:4f8:c010::1:2606:3333:4700:aaaa:bbbb:cccc:dddd:eeee:3a01:4f8:c010::5555", "2a01:4f8:c010::x"),
            ("vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.992fa", "vpn-2a01:4f8:c010::x2fa"),
            ("vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.01fa", "vpn-2a01:4f8:c010::xfa"),
            ("vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.9999", "vpn-2a01:4f8:c010::x99"),
            ("fd00:2606:4700:4700::1...", "fd00:2606:4700:4700::1..."),
            ("2001:db8:2606:4700:4700::1...", "2001:db8:2606:4700:4700::1..."),
            ("...fd00:2606:4700:4700::1...", "...fd00:2606:4700:4700::1..."),
            ("fd00:2606:4700:4700::1...next", "fd00:2606:4700:4700::1...next"),
            ("prev...fd00:2606:4700:4700::1...next", "prev...fd00:2606:4700:4700::1...next"),
            ("fd00:2606:4700:4700::1.next", "fd00:2606:4700:4700::1.next"),
            ("fd00:2606:4700:4700::1.failed", "fd00:2606:4700:4700::1.failed"),
            ("fd00:2606:4700:4700::1.error", "fd00:2606:4700:4700::1.error"),
            ("fd00:2606:4700:4700::1.done", "fd00:2606:4700:4700::1.done"),
            ("failed.fd00:2606:4700:4700::1", "failed.fd00:2606:4700:4700::1"),
            ("fd00:2606:4700:4700::1.443", "fd00:2606:4700:4700::1.443"),
            ("fd00:2606:4700:4700::1...2606:4700:4700::1111", "fd00:2606:4700:4700::1...2606:4700:4700::x"),
            ("fd00:2606:4700:4700::1.2.2606:4700:4700::1111", "fd00:2606:4700:4700::1.2.2606:4700:4700::x"),
            ("fd00:2606:4700:4700:1111:2222:3333:10.11.12.13", "fd00:2606:4700:4700::x"),
            ("fd00:2606:4700:4700::1.88.198.45.19", "fd00:2606:4700:4700::x.19"),
            ("2606:4700::6810:7b60.88.198.45.19", "2606:4700::6810:7b60.x.x.x.x"),
            ("fe80::1.49.12.10.22.", "fe80::1.x.x.x.x."),
            ("fd00:2606:4700:4700::1.2.2606:4700:4700:1111:2222:3333:4444:5555", "fd00:2606:4700:4700::1.2.2606:4700:4700::x"),
            ("vpn::2a01::dead:2606:4700:4700:1111:2222:3333:4444:5555", "vpn::2a01:0:0::x"),
            ("fd00:2606:4700:4700::999.88.198.45.19", "fd00:2606:4700:4700::999.x.x.x.x"),
            ("fe80::1.49.12.10.22.x", "fe80::1.x.x.x.x.x"),
            ("fe80::1.2.88.198.45.19", "fe80::1.x.x.x.x"),
            ("fe80::1.2.3.4.88.198.45.19", "fe80::1.x.x.x.x"),
            ("fe80::1.88.198.45.19.10.0.0.1", "fe80::1.x.x.x.x.1"),
            ("fe80::1.10.0.0.1", "fe80::1.10.0.0.1"),
            ("node-88.198.45.19.x", "node-88.198.45.x.x"),
            ("cafe.1.2.3.4.5", "cafe.1.2.3.x.5"),
            ("cafe.1.2.3.4.99999", "cafe.1.2.3.4.99999"),
            ("cafe.0.1.2.3.4", "cafe.0.1.2.3.4"),
            ("fe80::1.11.2.3.4a1.5.6.7.8", "fe80::1.x.x.x.xa1.5.6.x.8"),
            ("fe80::1.11.2.3.4a1.5.6.7.8 trailing ok", "fe80::1.x.x.x.xa1.5.6.x.8 trailing ok"),
            ("::999.88.198.45.19", "::999.x.x.x.x"),
            ("::ffff:999.88.198.45.19", "::ffff:999.x.x.x.x"),
            ("fe80::ffff:10.88.198.45.19", "fe80::ffff:10.x.x.x.x"),
            ("web::ffff:10.88.198.45.19", "web::ffff:10.x.x.x.x"),
            ("8.8.8.8.81", "8.8.8.x.81"),
            ("88.104.16.123.96", "88.104.16.x.96"),
            ("dns:88.10.45.19.53", "dns:88.10.45.x.53"),
            ("64:ff9b:0:0:0:0:88.10.45.19.80", "64:ff9b:0:0:0:0:88.10.45.x.80"),
            ("64:ff9b:0:0:0:0:10.0.0.1.80", "64:ff9b:0:0:0:0:10.0.0.1.80"),
            ("fe80::1.2.3.4a88.10.45.19.80", "fe80::1.2.3.xa88.10.45.x.80"),
            ("999.88.198.45.19", "999.88.198.45.x"),
            ("8.8.8.8.0", "8.8.8.x.0"),
            ("dns:999.88.198.45.19.443", "dns:999.88.198.45.x.443"),
            ("dns:999.88.198.45.19.53", "dns:999.88.198.45.x.53"),
            ("dns:999.888.88.198.45.19.53", "dns:999.888.88.198.45.x.53"),
            ("dns:999.88.198.45.19.443.49.12.10.22.53", "dns:999.88.198.45.x.443.49.12.10.x.53"),
            ("dns:64:ff9b::88.10.45.19.53", "dns:64:ff9b::88.10.45.x.53"),
            ("dns:0:0:0:0:0:ffff:88.10.45.19.53", "dns:0:0:0:0:0:ffff:88.10.45.x.53"),
            ("web:64:ff9b::88.10.45.19.53", "web:64:ff9b::88.10.45.x.53"),
            ("web:0:0:0:0:0:ffff:88.10.45.19.53", "web:0:0:0:0:0:ffff:88.10.45.x.53"),
            ("a:b:64:ff9b:0:0:0:0:88.10.45.19.53", "a:b:64:ff9b:0:0:0:0:88.10.45.x.53"),
            ("vpn::64:ff9b::88.10.45.19.53", "vpn::64:ff9b::88.10.45.x.53"),
            ("web:64:ff9b::10.88.198.45.19", "web:64:ff9b::10.x.x.x.x"),
            ("dns:64:ff9b::10.0.0.1.53", "dns:64:ff9b::10.0.0.1.53"),
            ("dns:0:0:0:0:0:ffff:999.88.198.45.19", "dns:0:0:0:0:0:ffff:999.x.x.x.x"),
            ("OID 1.3.6.1.4.1", "OID 1.3.6.1.4.1"),
            ("999.192.168.1.10.53", "999.192.168.1.10.53"),
            ("dns:64:ff9b::10.88.198.45.19", "dns:64:ff9b::10.x.x.x.x"),
            ("dns:0:0:0:0:0:ffff:10.88.198.45.19", "dns:0:0:0:0:0:ffff:10.x.x.x.x"),
            ("vpn::ffff:10.88.198.45.19", "vpn::ffff:10.x.x.x.x"),
            ("dns:::10.88.198.45.19", "dns:::10.x.x.x.x"),
            ("web:0::0:88.10.45.19.53", "web:0::0:88.10.45.x.53"),
            ("dns:::88.10.45.19.53", "dns:::88.10.45.x.53"),
            ("web:::88.10.45.19.53", "web:::88.10.45.x.53"),
            ("web:0::88.10.45.19.53", "web:0::88.10.45.x.53"),
            ("web::0:88.10.45.19.53", "web::0:88.10.45.x.53"),
            ("vpn::0:88.10.45.19.53", "vpn::0:88.10.45.x.53"),
            ("fe80::0:1.10.0.0.1", "fe80::0:1.10.0.0.1"),
            ("[::ffff:104.16.123.96.80]", "[::ffff:104.16.123.96.80]"),
            ("web::88.10.45.19.53", "web::88.10.45.x.53"),
            ("node::88.10.45.19.53", "node::88.10.45.x.53"),
            ("wfd00::88.10.45.19.53", "wfd00::88.10.45.x.53"),
            ("dns:0::0:88.10.45.19.53", "dns:0::0:88.10.45.x.53"),
            ("dns:0:0:0:0:0:0:88.10.45.19.53", "dns:0:0:0:0:0:0:88.10.45.x.53"),
            ("dns:0::0:10.88.198.45.19", "dns:0::0:10.x.x.x.x"),
            ("fe80:0::1.10.0.0.1", "fe80:0::1.10.0.0.1"),
            ("fe80:0::1.104.16.123.96", "fe80:0::1.104.16.123.96"),
            ("fe80:0::1.88.198.45.19", "fe80:0::1.x.x.x.x"),
            ("fd00:0::0:1.10.0.0.1", "fd00:0::0:1.10.0.0.1"),
            ("dns:fe80::1.10.0.0.1", "dns:fe80::1.10.0.0.1"),
            ("dns:fe80::1.88.198.45.19", "dns:fe80::1.x.x.x.x"),
            ("web:fe80::1.10.0.0.1", "web:fe80::1.10.0.0.1"),
            ("node:fe80::1.104.16.123.96", "node:fe80::1.104.16.123.96"),
            ("web:fe80::1.88.198.45.19", "web:fe80::1.x.x.x.x"),
            ("fe80:0:0:0:0:0::1.10.0.0.1", "fe80:0:0:0:0:0::1.10.0.0.1"),
            ("fe80:0:0:0:0:0:0:1.104.16.123.96", "fe80:0:0:0:0:0:0:1.104.16.123.96"),
            ("fe80:0:0:0:0:0:0:1.88.198.45.19", "fe80:0:0:0:0:0:0:1.x.x.x.x"),
            ("web:fe80:0:0:0:0:0:0:1.10.0.0.1", "web:fe80:0:0:0:0:0:0:1.10.0.0.1"),
            ("web:fe80:0:0:0:0:0:0:1.88.198.45.19", "web:fe80:0:0:0:0:0:0:1.x.x.x.x"),
            ("fd00:0:0:0:0:0:0:1.10.0.0.1", "fd00:0:0:0:0:0:0:1.10.0.0.1"),
            ("2001:db8:0:0:0:0:0:1.10.0.0.1", "2001:db8:0:0:0:0:0:1.10.0.0.1"),
            ("0:0:0:0:0:0:0:1.10.0.0.1", "0:0:0:0:0:0:0:1.10.0.0.1"),
            ("0:0:0:0:0:0:0:1.88.198.45.19", "0:0:0:0:0:0:0:1.x.x.x.x"),
            ("web:fe80::ffff:10.88.198.45.19", "web:fe80::ffff:10.x.x.x.x"),
            ("0:0:0:0:0:0::1.10.0.0.1", "0:0:0:0:0:0::1.10.0.0.1"),
            ("0:0:0:0:0:0::1.88.198.45.19", "0:0:0:0:0:0::1.x.x.x.x"),
            ("web:0:0:0:0:0:0::1.104.16.123.96", "web:0:0:0:0:0:0::1.104.16.123.96"),
            ("::0:0:0:0:0:0:1.10.0.0.1", "::0:0:0:0:0:0:1.10.0.0.1"),
            ("web::0:0:0:0:0:0:1.10.0.0.1", "web::0:0:0:0:0:0:1.10.0.0.1"),
            ("0:0:0::0:0:0:1.88.198.45.19", "0:0:0::0:0:0:1.x.x.x.x"),
            ("0:0:0:0:0::88.10.45.19.53", "0:0:0:0:0::88.10.45.x.53"),
            ("web:fe80::88.10.45.19.53", "web:fe80::88.10.45.19.53"),
            ("fe80::1.10.0.0.1a88.198.45.19", "fe80::1.10.0.0.1a88.198.45.x"),
            ("fe80::1.2.3.4a88.198.45.19.443", "fe80::1.2.3.xa88.198.45.x.443"),
            ("2001:db8:2606:1:2:3::10.11.12.13", "2001:db8:2606:1:2::x"),
            ("fd00:2001:db8:2606:1:2:3::10.11.12.13", "fd00:2001:db8:2606:1:2::x"),
            ("fe80::1.88.198.45.19.443", "fe80::1.x.x.x.x.443"),
            ("fe80::1.88.198.45.19.8080", "fe80::1.x.x.x.x.8080"),
            ("fe80::1.88.198.45.19.65535", "fe80::1.x.x.x.x.65535"),
            ("fe80::88.198.45.19.443", "fe80::88.198.45.x.443"),
            ("88.198.45.19.443", "88.198.45.x.443"),
            ("192.168.1.10.443", "192.168.1.10.443"),
            ("104.16.123.96.443", "104.16.123.96.443"),
            ("fe80::1.104.16.123.96", "fe80::1.104.16.123.96"),
            ("fe80::1.10.0.0.1.443", "fe80::1.10.0.0.1.443"),
            ("fe80::1.10.0.0.1.88.198.45.19", "fe80::1.x.x.x.x"),
            ("fe80::1.88.198.45.19.999.49.12.10.22.443", "fe80::1.x.x.x.x.443"),
            ("::ffff:88.104.16.123.96", "::ffff:88.104.16.x.96"),
            ("::ffff:88.10.45.19.80", "::ffff:88.10.45.x.80"),
            ("0:0:0:0:0:ffff:88.10.45.19.80", "0:0:0:0:0:ffff:88.10.45.x.80"),
            ("64:ff9b::88.10.45.19.80", "64:ff9b::88.10.45.x.80"),
            ("::88.10.45.19.80", "::88.10.45.x.80"),
            ("web::ffff:88.10.45.19.80", "web::ffff:88.10.45.x.80"),
            ("::ffff:10.0.0.1.80", "::ffff:10.0.0.1.80"),
            ("::ffff:104.16.123.96.80", "::ffff:104.16.123.96.80"),
            ("::ffff:88.10.45.19.80.10.0.0.1", "::ffff:88.10.45.x.x.x.x.x.1"),
            ("::ffff:88.10.45.19.10.0.0.1.80", "::ffff:88.10.45.x.10.0.0.1.80"),
            ("::ffff:10.0.0.1.88.198.45.19", "::ffff:10.x.x.x.x"),
            ("8.8.8.8.53", "8.8.8.x.53"),
            ("88.198.45.19.80", "88.198.45.x.80"),
            ("88.198.45.19.22", "88.198.45.x.22"),
            ("88.198.45.19.123", "88.198.45.x.123"),
            ("1.1.1.1.53", "1.1.1.1.53"),
            ("192.168.1.10.53", "192.168.1.10.53"),
            ("104.16.123.96.80", "104.16.123.96.80"),
        ]
        for (raw, expected) in round8Cases {
            let once = AddressClassification.maskIPsInText(raw, showFull: false)
            XCTAssertEqual(once, expected, "Input: \(raw)")
            let twice = AddressClassification.maskIPsInText(once, showFull: false)
            XCTAssertEqual(twice, expected, "Idempotency failed for: \(once)")
        }

        // Bounded linear-time runtime guard for long colon-separated inputs.
        let perfInputs = [
            String(repeating: "aa:", count: 512) + "aa",
            String(repeating: "2606:", count: 512) + "1111",
            String(repeating: "2606::", count: 512),
            "fe80::" + String(repeating: "88.", count: 512) + "19",
            "fe80::" + String(repeating: "1.10.0.0.1a", count: 512),
            "fe80::" + String(repeating: "1.10.0.0.1a", count: 2048),
            "fe80::" + String(repeating: "1.11.2.3.4a", count: 512),
            "fe80::" + String(repeating: "1.11.2.3.4a", count: 8192),
        ]
        for sample in perfInputs {
            let t0 = DispatchTime.now().uptimeNanoseconds
            _ = AddressClassification.maskIPsInText(sample, showFull: false)
            let elapsedSec = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000_000.0
            XCTAssertLessThan(elapsedSec, 0.5, "maskIPsInText exceeded 0.5s (\(elapsedSec)s) on input length \(sample.count)")
        }

        // ReportSanitizer must mask process names, PF anchor names, PF notes, and wake-test leaked sockets.
        let report = AuditReport(
            timestampISO8601: "2026-12-20T00:00:00Z",
            host: HostInfo(osVersion: "15.0.0", architecture: "arm64", uid: 501, euid: 501, elevated: false, probeUID: 501, ipsMasked: true, offline: true),
            topology: TopologySnapshot(
                physicalInterface: "en0",
                physicalIPv4: "192.168.1.10",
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
                tunnelOwnerProcess: "proxy-49.12.10.22",
                activeVPNs: [
                    "Tailscale",
                    "vpn_2606:4700:4700::1111",
                    "dc:2606:4700:4700::1111",
                    "vpn2606:4700:4700::1111",
                    "office2606:4700:4700::1111",
                    "web2606:4700:4700::1111",
                    "vpn2606:4700:4700::1111corp",
                    "vpn::2606:4700:4700::1111",
                    "peer::2a01:4f8:c010:1234::abcd",
                    "vpn::2606:4700:4700::1111::prod",
                    "peer::2a01:4f8:c010:1234::abcd::prod",
                    "vpn::2606:4700:4700::1111::cafe",
                    "2606:4700:4700::1111::2a01:4f8:c010:1234::abcd",
                    "vpn::2a01:4f8:c010:1234::::prod",
                    "vpn::2a01:4f8:c010:1234:::prod",
                    "vpn::2606:4700::6810:7b60:abcdx",
                    "vpn::2606:4700::6810:7b60:1111corp",
                    "2606:4700::6810:7b60::2a01:4f8:c010:1234::abcd",
                    "vpn::2001:db8::2a01:4f8:c010:1234::abcd::prod",
                    "vpn::2606:4700::6810:7b60:1234:abcdx",
                    "vpn::2a01:4f8:c010:1234::abcd\u{0301}",
                    "vpn::2a01:4f8:c010:1234::\u{0301}",
                    "vpn::2a01:4f8:c010:1234:1:2:3:abcd.1.2.3",
                    "vpn::2a01:4f8:c010:1234::1111dead.1.2.3",
                    "vpn::2a01:4f8:c010:1234::abcd.88.198.45.19",
                    "vpn::2606:4700:0:0:0:0:6810:7b60:2606:4700:4700::1111",
                    "2a01:4f8:c010:1234:1:2:3:4:2606:4700:4700::1111",
                    "vpn-1.2.3.2606:4700:4700::1111",
                    "vpn::2606:4700::6810:7b60.1.2.2606:4700:4700::1111",
                    "vpn::2a01:4f8:c010:1234:1::abcd:2606:4700:4700:1111:2222:3333:4444:5555",
                    "vpn::2a01::1:2606:4700:4700:1111:2222:3333:4444:5555",
                    "vpn::2a01:4f8:c010:1234::2606:4700:4700:1111:2222:3333:4444:5555",
                    "vpn::2606:4700::6810:7b60:2606:4700:4700:1111:2222:3333:4444:5555",
                    "2a01:4f8:c010:1234::88.198.45.19.extra",
                    "vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.13corp",
                    "vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.13dead",
                    "2a01:4f8:c010:1234::88.198.45.19c.extra",
                    "vpn::2a01:4f8:c010:1234:1:2::2222:2606:4700:4700:1111:2222:3333:4444:abcd",
                    "vpn::2a01:4f8:c010:1234::2222:2606:4700:4700:1111:2222:3333:4444:abcd",
                    "vpn::2a01:4f8:c010:1234::abcd:2606:4700:3333:1111:eeee::abcd",
                    "vpn::2a01:4f8:c010:1234::2606:4700:3333:1111:eeee::abcd",
                    "2a01:4f8:c010::1:2bad:dead:beef:2606:4700:4700::1111",
                    "2a01:4f8:c010::1:2bad:dead:beef:2606:4700:4700::1111:3a01:4f8:c010:1111:2222:3333:4444:5555",
                    "vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.992fa",
                    "vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.01fa",
                    "vpn-2a01:4f8:c010:1234:5678:9abc:10.11.12.9999",
                    "fd00:2606:4700:4700::1...",
                    "2001:db8:2606:4700:4700::1...",
                    "...fd00:2606:4700:4700::1...",
                    "fd00:2606:4700:4700::1...next",
                    "prev...fd00:2606:4700:4700::1...next",
                    "fd00:2606:4700:4700::1.next",
                    "fd00:2606:4700:4700::1.failed",
                    "fd00:2606:4700:4700::1.error",
                    "fd00:2606:4700:4700::1.done",
                    "failed.fd00:2606:4700:4700::1",
                    "fd00:2606:4700:4700::1.443",
                    "fd00:2606:4700:4700::1...2606:4700:4700::1111",
                    "fd00:2606:4700:4700::1.2.2606:4700:4700::1111",
                    "fd00:2606:4700:4700:1111:2222:3333:10.11.12.13",
                    "fd00:2606:4700:4700::1.88.198.45.19",
                    "2606:4700::6810:7b60.88.198.45.19",
                    "fe80::1.49.12.10.22.",
                    "fd00:2606:4700:4700::1.2.2606:4700:4700:1111:2222:3333:4444:5555",
                    "vpn::2a01::dead:2606:4700:4700:1111:2222:3333:4444:5555",
                    "fd00:2606:4700:4700::999.88.198.45.19",
                    "fe80::1.49.12.10.22.x",
                    "fe80::1.2.88.198.45.19",
                    "fe80::1.2.3.4.88.198.45.19",
                    "fe80::1.88.198.45.19.10.0.0.1",
                    "fe80::1.10.0.0.1",
                    "node-88.198.45.19.x",
                    "cafe.1.2.3.4.5",
                    "cafe.1.2.3.4.99999",
                    "cafe.0.1.2.3.4",
                    "fe80::1.11.2.3.4a1.5.6.7.8",
                    "fe80::1.11.2.3.4a1.5.6.7.8 trailing ok",
                    "::999.88.198.45.19",
                    "::ffff:999.88.198.45.19",
                    "fe80::ffff:10.88.198.45.19",
                    "web::ffff:10.88.198.45.19",
                    "8.8.8.8.81",
                    "88.104.16.123.96",
                    "dns:88.10.45.19.53",
                    "64:ff9b:0:0:0:0:88.10.45.19.80",
                    "64:ff9b:0:0:0:0:10.0.0.1.80",
                    "fe80::1.2.3.4a88.10.45.19.80",
                    "999.88.198.45.19",
                    "8.8.8.8.0",
                    "dns:999.88.198.45.19.443",
                    "dns:999.88.198.45.19.53",
                    "dns:999.888.88.198.45.19.53",
                    "dns:999.88.198.45.19.443.49.12.10.22.53",
                    "dns:64:ff9b::88.10.45.19.53",
                    "dns:0:0:0:0:0:ffff:88.10.45.19.53",
                    "web:64:ff9b::88.10.45.19.53",
                    "web:0:0:0:0:0:ffff:88.10.45.19.53",
                    "a:b:64:ff9b:0:0:0:0:88.10.45.19.53",
                    "vpn::64:ff9b::88.10.45.19.53",
                    "web:64:ff9b::10.88.198.45.19",
                    "dns:64:ff9b::10.0.0.1.53",
                    "dns:0:0:0:0:0:ffff:999.88.198.45.19",
                    "OID 1.3.6.1.4.1",
                    "999.192.168.1.10.53",
                    "dns:64:ff9b::10.88.198.45.19",
                    "dns:0:0:0:0:0:ffff:10.88.198.45.19",
                    "vpn::ffff:10.88.198.45.19",
                    "dns:::10.88.198.45.19",
                    "web:0::0:88.10.45.19.53",
                    "dns:::88.10.45.19.53",
                    "web:::88.10.45.19.53",
                    "web:0::88.10.45.19.53",
                    "web::0:88.10.45.19.53",
                    "vpn::0:88.10.45.19.53",
                    "fe80::0:1.10.0.0.1",
                    "[::ffff:104.16.123.96.80]",
                    "web::88.10.45.19.53",
                    "node::88.10.45.19.53",
                    "wfd00::88.10.45.19.53",
                    "dns:0::0:88.10.45.19.53",
                    "dns:0:0:0:0:0:0:88.10.45.19.53",
                    "dns:0::0:10.88.198.45.19",
                    "fe80:0::1.10.0.0.1",
                    "fe80:0::1.104.16.123.96",
                    "fe80:0::1.88.198.45.19",
                    "fd00:0::0:1.10.0.0.1",
                    "dns:fe80::1.10.0.0.1",
                    "dns:fe80::1.88.198.45.19",
                    "web:fe80::1.10.0.0.1",
                    "node:fe80::1.104.16.123.96",
                    "web:fe80::1.88.198.45.19",
                    "fe80:0:0:0:0:0::1.10.0.0.1",
                    "fe80:0:0:0:0:0:0:1.104.16.123.96",
                    "fe80:0:0:0:0:0:0:1.88.198.45.19",
                    "web:fe80:0:0:0:0:0:0:1.10.0.0.1",
                    "web:fe80:0:0:0:0:0:0:1.88.198.45.19",
                    "fd00:0:0:0:0:0:0:1.10.0.0.1",
                    "2001:db8:0:0:0:0:0:1.10.0.0.1",
                    "0:0:0:0:0:0:0:1.10.0.0.1",
                    "0:0:0:0:0:0:0:1.88.198.45.19",
                    "web:fe80::ffff:10.88.198.45.19",
                    "0:0:0:0:0:0::1.10.0.0.1",
                    "0:0:0:0:0:0::1.88.198.45.19",
                    "web:0:0:0:0:0:0::1.104.16.123.96",
                    "::0:0:0:0:0:0:1.10.0.0.1",
                    "web::0:0:0:0:0:0:1.10.0.0.1",
                    "0:0:0::0:0:0:1.88.198.45.19",
                    "0:0:0:0:0::88.10.45.19.53",
                    "web:fe80::88.10.45.19.53",
                    "fe80::1.10.0.0.1a88.198.45.19",
                    "fe80::1.2.3.4a88.198.45.19.443",
                    "2001:db8:2606:1:2:3::10.11.12.13",
                    "fd00:2001:db8:2606:1:2:3::10.11.12.13",
                    "fe80::1.88.198.45.19.443",
                    "fe80::1.88.198.45.19.8080",
                    "fe80::1.88.198.45.19.65535",
                    "fe80::88.198.45.19.443",
                    "88.198.45.19.443",
                    "192.168.1.10.443",
                    "104.16.123.96.443",
                    "fe80::1.104.16.123.96",
                    "fe80::1.10.0.0.1.443",
                    "fe80::1.10.0.0.1.88.198.45.19",
                    "fe80::1.88.198.45.19.999.49.12.10.22.443",
                    "::ffff:88.104.16.123.96",
                    "::ffff:88.10.45.19.80",
                    "0:0:0:0:0:ffff:88.10.45.19.80",
                    "64:ff9b::88.10.45.19.80",
                    "::88.10.45.19.80",
                    "web::ffff:88.10.45.19.80",
                    "::ffff:10.0.0.1.80",
                    "::ffff:104.16.123.96.80",
                    "::ffff:88.10.45.19.80.10.0.0.1",
                    "::ffff:88.10.45.19.10.0.0.1.80",
                    "::ffff:10.0.0.1.88.198.45.19",
                    "8.8.8.8.53",
                    "88.198.45.19.80",
                    "88.198.45.19.22",
                    "88.198.45.19.123",
                    "1.1.1.1.53",
                    "192.168.1.10.53",
                    "104.16.123.96.80",
                    "2a01:4f8:c010::1:2606:3333:4700:aaaa:bbbb:cccc:dddd:eeee:3a01:4f8:c010::5555",
                ],
                routeConflict: nil,
                pfSummary: PFSummary(
                    inspected: true,
                    requiresRootNote: "debug 49.12.10.22.",
                    declaredAnchors: ["anchor-88.198.45.19"],
                    enforcingAnchors: ["anchor-49.12.10.22."],
                    activeAnchors: ["anchor-49.12.10.22."]
                )
            ),
            checks: [],
            watch: WatchSummary(
                durationSeconds: 1,
                requestedSeconds: 1,
                interruptedEarly: false,
                sampleCount: 2,
                socketSampleFailures: 0,
                leakedSockets: [
                    SocketLeakSample(
                        proto: "tcp4",
                        processName: "curl-49.12.10.22",
                        pid: 123,
                        localAddress: "192.168.1.10",
                        foreignAddress: "49.12.10.22",
                        foreignPort: 443,
                        deltaTxBytes: 120,
                        isTunnelTransport: false
                    )
                ],
                routeTransitions: [],
                dnsChanges: 0,
                wakeEvents: 0
            ),
            wakeTest: WakeTestResult(
                wakeDetected: true,
                timedOut: false,
                interrupted: false,
                observedDurationMs: 1000,
                sampleCount: 5,
                leakedSockets: [
                    SocketLeakSample(
                        proto: "tcp4",
                        processName: "agent-88.198.45.19",
                        pid: 456,
                        localAddress: "192.168.1.10",
                        foreignAddress: "88.198.45.19",
                        foreignPort: 443,
                        deltaTxBytes: 256,
                        isTunnelTransport: false
                    )
                ],
                events: []
            )
        )
        let sanitized = ReportSanitizer.sanitize(report, showIPs: false)
        let encoded = (try? JSONEncoder().encode(sanitized)).map { String(decoding: $0, as: UTF8.self) } ?? ""
        let terminal = ReportRenderer.renderTerminal(sanitized, useColor: false)
        XCTAssertFalse(encoded.contains("49.12.10.22"))
        XCTAssertFalse(encoded.contains("88.198.45.19"))
        XCTAssertFalse(encoded.contains("2606:4700:4700::1111"))
        XCTAssertFalse(terminal.contains("2606:4700:4700::1111"))
        XCTAssertFalse(encoded.contains("2a01:4f8:c010:1234::abcd"))
        XCTAssertFalse(terminal.contains("2a01:4f8:c010:1234::abcd"))
        XCTAssertTrue(encoded.contains("49.12.10.x"))
        XCTAssertTrue(encoded.contains("88.198.45.x"))
        XCTAssertTrue(encoded.contains("vpn_2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("dc:2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("peer::2a01:4f8:c010::x"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:4700::x::prod"))
        XCTAssertTrue(encoded.contains("peer::2a01:4f8:c010::x::prod"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:4700::x::cafe"))
        XCTAssertTrue(encoded.contains("2606:4700:4700::x::2a01:4f8:c010::x"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700:4700::x::prod"))
        XCTAssertTrue(terminal.contains("2606:4700:4700::x::2a01:4f8:c010::x"))
        XCTAssertFalse(encoded.contains("2a01:4f8:c010:1234::::prod"))
        XCTAssertFalse(terminal.contains("2a01:4f8:c010:1234::::prod"))
        XCTAssertFalse(encoded.contains("6810:7b60:abcd"))
        XCTAssertFalse(terminal.contains("6810:7b60:abcd"))
        XCTAssertFalse(encoded.contains("6810:7b60:1111"))
        XCTAssertFalse(terminal.contains("6810:7b60:1111"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::x::prod"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::x::prod"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:0::xx"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700:0::xx"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:0::xcorp"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700:0::xcorp"))
        XCTAssertTrue(encoded.contains("2606:4700::6810:7b60::2a01:4f8:c010::x"))
        XCTAssertTrue(terminal.contains("2606:4700::6810:7b60::2a01:4f8:c010::x"))
        XCTAssertFalse(encoded.contains("2a01:4f8:c010:1234::abcd"))
        XCTAssertFalse(terminal.contains("2a01:4f8:c010:1234::abcd"))
        XCTAssertFalse(encoded.contains(":abcdx"))
        XCTAssertFalse(terminal.contains(":abcdx"))
        XCTAssertTrue(encoded.contains("vpn::2001:db8::2a01:4f8:c010::x::prod"))
        XCTAssertTrue(terminal.contains("vpn::2001:db8::2a01:4f8:c010::x::prod"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::x\u{0301}"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::x\u{0301}"))
        XCTAssertFalse(terminal.contains("::xx\u{0301}"))
        XCTAssertFalse(encoded.contains("abcd.1.2.3"))
        XCTAssertFalse(terminal.contains("abcd.1.2.3"))
        XCTAssertFalse(encoded.contains("1111dead.1.2.3"))
        XCTAssertFalse(terminal.contains("1111dead.1.2.3"))
        XCTAssertFalse(encoded.contains("abcd.88.198.45.19"))
        XCTAssertFalse(terminal.contains("abcd.88.198.45.19"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::x.1.2.3"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::x.1.2.3"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::xdead.1.2.3"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::xdead.1.2.3"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::x.88.198.45.x"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::x.88.198.45.x"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:0:0:0:0:6810:7b60:2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700:0:0:0:0:6810:7b60:2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("2a01:4f8:c010::x:2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("2a01:4f8:c010::x:2606:4700:4700::x"))
        XCTAssertFalse(encoded.contains("1.2.3.2606:4700:4700::1111"))
        XCTAssertFalse(terminal.contains("1.2.3.2606:4700:4700::1111"))
        XCTAssertFalse(encoded.contains("1111:2222:3333:4444:5555"))
        XCTAssertFalse(terminal.contains("1111:2222:3333:4444:5555"))
        XCTAssertTrue(encoded.contains("vpn-1.2.3.2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("vpn-1.2.3.2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700::6810:7b60.1.2.2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700::6810:7b60.1.2.2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("vpn::2a01:4f8:c010::x"))
        XCTAssertTrue(terminal.contains("vpn::2a01:4f8:c010::x"))
        XCTAssertTrue(encoded.contains("vpn::2a01:0:0::x"))
        XCTAssertTrue(terminal.contains("vpn::2a01:0:0::x"))
        XCTAssertTrue(encoded.contains("vpn::2606:4700:0::x"))
        XCTAssertTrue(terminal.contains("vpn::2606:4700:0::x"))
        XCTAssertFalse(encoded.contains("aaaa:bbbb:cccc:dddd:eeee"))
        XCTAssertFalse(terminal.contains("aaaa:bbbb:cccc:dddd:eeee"))
        XCTAssertFalse(encoded.contains("3a01:4f8:c010::5555"))
        XCTAssertFalse(terminal.contains("3a01:4f8:c010::5555"))
        XCTAssertFalse(encoded.contains("10.11.12.13"))
        XCTAssertFalse(terminal.contains("10.11.12.13"))
        XCTAssertFalse(encoded.contains("88.198.45.19"))
        XCTAssertFalse(terminal.contains("88.198.45.19"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::x.19"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::x.19"))
        XCTAssertTrue(encoded.contains("2606:4700::6810:7b60.x.x.x.x"))
        XCTAssertTrue(terminal.contains("2606:4700::6810:7b60.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x."))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x."))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.2.2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.2.2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::999.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::999.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fe80::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("node-88.198.45.x.x"))
        XCTAssertTrue(terminal.contains("node-88.198.45.x.x"))
        XCTAssertTrue(encoded.contains("cafe.1.2.3.x.5"))
        XCTAssertTrue(terminal.contains("cafe.1.2.3.x.5"))
        XCTAssertTrue(encoded.contains("cafe.1.2.3.4.99999"))
        XCTAssertTrue(terminal.contains("cafe.1.2.3.4.99999"))
        XCTAssertTrue(encoded.contains("cafe.0.1.2.3.4"))
        XCTAssertTrue(terminal.contains("cafe.0.1.2.3.4"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x.1"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x.1"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.xa1.5.6.x.8"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.xa1.5.6.x.8"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.xa1.5.6.x.8 trailing ok"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.xa1.5.6.x.8 trailing ok"))
        XCTAssertFalse(encoded.contains("::999.88.198.45.19"))
        XCTAssertFalse(terminal.contains("::999.88.198.45.19"))
        XCTAssertFalse(encoded.contains("::ffff:999.88.198.45.19"))
        XCTAssertFalse(terminal.contains("::ffff:999.88.198.45.19"))
        XCTAssertFalse(encoded.contains("fe80::ffff:10.88.198.45.19"))
        XCTAssertFalse(terminal.contains("fe80::ffff:10.88.198.45.19"))
        XCTAssertFalse(encoded.contains("web::ffff:10.88.198.45.19"))
        XCTAssertFalse(terminal.contains("web::ffff:10.88.198.45.19"))
        XCTAssertFalse(encoded.contains("8.8.8.8.81"))
        XCTAssertFalse(terminal.contains("8.8.8.8.81"))
        XCTAssertFalse(encoded.contains("88.104.16.123.96"))
        XCTAssertFalse(terminal.contains("88.104.16.123.96"))
        XCTAssertFalse(encoded.contains("dns:88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("dns:88.10.45.19.53"))
        XCTAssertFalse(encoded.contains("64:ff9b:0:0:0:0:88.10.45.19.80"))
        XCTAssertFalse(terminal.contains("64:ff9b:0:0:0:0:88.10.45.19.80"))
        XCTAssertTrue(encoded.contains("::999.x.x.x.x"))
        XCTAssertTrue(terminal.contains("::999.x.x.x.x"))
        XCTAssertTrue(encoded.contains("::ffff:999.x.x.x.x"))
        XCTAssertTrue(terminal.contains("::ffff:999.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80::ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fe80::ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web::ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("web::ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("8.8.8.x.81"))
        XCTAssertTrue(terminal.contains("8.8.8.x.81"))
        XCTAssertTrue(encoded.contains("88.104.16.x.96"))
        XCTAssertTrue(terminal.contains("88.104.16.x.96"))
        XCTAssertTrue(encoded.contains("dns:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("64:ff9b:0:0:0:0:88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("64:ff9b:0:0:0:0:88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("64:ff9b:0:0:0:0:10.0.0.1.80"))
        XCTAssertTrue(terminal.contains("64:ff9b:0:0:0:0:10.0.0.1.80"))
        XCTAssertTrue(encoded.contains("fe80::1.2.3.xa88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("fe80::1.2.3.xa88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("999.88.198.45.x"))
        XCTAssertTrue(terminal.contains("999.88.198.45.x"))
        XCTAssertTrue(encoded.contains("8.8.8.x.0"))
        XCTAssertTrue(terminal.contains("8.8.8.x.0"))
        XCTAssertFalse(encoded.contains("dns:999.88.198.45.19.443"))
        XCTAssertFalse(terminal.contains("dns:999.88.198.45.19.443"))
        XCTAssertFalse(encoded.contains("dns:999.88.198.45.19.53"))
        XCTAssertFalse(terminal.contains("dns:999.88.198.45.19.53"))
        XCTAssertFalse(encoded.contains("dns:64:ff9b::88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("dns:64:ff9b::88.10.45.19.53"))
        XCTAssertFalse(encoded.contains("dns:0:0:0:0:0:ffff:88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("dns:0:0:0:0:0:ffff:88.10.45.19.53"))
        XCTAssertTrue(encoded.contains("dns:999.88.198.45.x.443"))
        XCTAssertTrue(terminal.contains("dns:999.88.198.45.x.443"))
        XCTAssertTrue(encoded.contains("dns:999.88.198.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:999.88.198.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:999.888.88.198.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:999.888.88.198.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:999.88.198.45.x.443.49.12.10.x.53"))
        XCTAssertTrue(terminal.contains("dns:999.88.198.45.x.443.49.12.10.x.53"))
        XCTAssertTrue(encoded.contains("dns:64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:0:0:0:0:0:ffff:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:0:0:0:0:0:ffff:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web:64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:0:0:0:0:0:ffff:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web:0:0:0:0:0:ffff:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("a:b:64:ff9b:0:0:0:0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("a:b:64:ff9b:0:0:0:0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("vpn::64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("vpn::64:ff9b::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:64:ff9b::10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("web:64:ff9b::10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("dns:64:ff9b::10.0.0.1.53"))
        XCTAssertTrue(terminal.contains("dns:64:ff9b::10.0.0.1.53"))
        XCTAssertTrue(encoded.contains("dns:0:0:0:0:0:ffff:999.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:0:0:0:0:0:ffff:999.x.x.x.x"))
        XCTAssertTrue(encoded.contains("OID 1.3.6.1.4.1"))
        XCTAssertTrue(terminal.contains("OID 1.3.6.1.4.1"))
        XCTAssertTrue(encoded.contains("999.192.168.1.10.53"))
        XCTAssertTrue(terminal.contains("999.192.168.1.10.53"))
        XCTAssertFalse(encoded.contains("dns:64:ff9b::10.88.198.45.19"))
        XCTAssertFalse(terminal.contains("dns:64:ff9b::10.88.198.45.19"))
        XCTAssertFalse(encoded.contains("dns:0:0:0:0:0:ffff:10.88.198.45.19"))
        XCTAssertFalse(terminal.contains("dns:0:0:0:0:0:ffff:10.88.198.45.19"))
        XCTAssertFalse(encoded.contains("web:0::0:88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("web:0::0:88.10.45.19.53"))
        XCTAssertFalse(encoded.contains("dns:::88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("dns:::88.10.45.19.53"))
        XCTAssertTrue(encoded.contains("dns:64:ff9b::10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:64:ff9b::10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("dns:0:0:0:0:0:ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:0:0:0:0:0:ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("vpn::ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("vpn::ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("dns:::10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:::10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web:0::0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web:0::0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web:::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:0::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web:0::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web::0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web::0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("vpn::0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("vpn::0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("fe80::0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fe80::0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("[::ffff:104.16.123.96.80]"))
        XCTAssertTrue(terminal.contains("[::ffff:104.16.123.96.80]"))
        XCTAssertFalse(encoded.contains("web::88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("web::88.10.45.19.53"))
        XCTAssertFalse(encoded.contains("node::88.10.45.19.53"))
        XCTAssertFalse(terminal.contains("node::88.10.45.19.53"))
        XCTAssertTrue(encoded.contains("web::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("web::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("node::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("node::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("wfd00::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("wfd00::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:0::0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:0::0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:0:0:0:0:0:0:88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("dns:0:0:0:0:0:0:88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("dns:0::0:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:0::0:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80:0::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fe80:0::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("fe80:0::1.104.16.123.96"))
        XCTAssertTrue(terminal.contains("fe80:0::1.104.16.123.96"))
        XCTAssertTrue(encoded.contains("fe80:0::1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fe80:0::1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fd00:0::0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fd00:0::0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("dns:fe80::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("dns:fe80::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("dns:fe80::1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("dns:fe80::1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web:fe80::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("web:fe80::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("node:fe80::1.104.16.123.96"))
        XCTAssertTrue(terminal.contains("node:fe80::1.104.16.123.96"))
        XCTAssertTrue(encoded.contains("web:fe80::1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("web:fe80::1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fe80:0:0:0:0:0::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fe80:0:0:0:0:0::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("fe80:0:0:0:0:0:0:1.104.16.123.96"))
        XCTAssertTrue(terminal.contains("fe80:0:0:0:0:0:0:1.104.16.123.96"))
        XCTAssertTrue(encoded.contains("fe80:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("fe80:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web:fe80:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("web:fe80:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("web:fe80:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("web:fe80:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("fd00:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("fd00:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("2001:db8:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("2001:db8:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0:0:0:1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web:fe80::ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("web:fe80::ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0:0::1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0:0::1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0:0::1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0:0::1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("web:0:0:0:0:0:0::1.104.16.123.96"))
        XCTAssertTrue(terminal.contains("web:0:0:0:0:0:0::1.104.16.123.96"))
        XCTAssertTrue(encoded.contains("::0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("::0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("web::0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(terminal.contains("web::0:0:0:0:0:0:1.10.0.0.1"))
        XCTAssertTrue(encoded.contains("0:0:0::0:0:0:1.x.x.x.x"))
        XCTAssertTrue(terminal.contains("0:0:0::0:0:0:1.x.x.x.x"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0::88.10.45.x.53"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0::88.10.45.x.53"))
        XCTAssertTrue(encoded.contains("web:fe80::88.10.45.19.53"))
        XCTAssertTrue(terminal.contains("web:fe80::88.10.45.19.53"))
        XCTAssertTrue(encoded.contains("fe80::1.10.0.0.1a88.198.45.x"))
        XCTAssertTrue(terminal.contains("fe80::1.10.0.0.1a88.198.45.x"))
        XCTAssertTrue(encoded.contains("fe80::1.2.3.xa88.198.45.x.443"))
        XCTAssertTrue(terminal.contains("fe80::1.2.3.xa88.198.45.x.443"))
        XCTAssertFalse(encoded.contains("2606:1:2:3::10.11.12.13"))
        XCTAssertFalse(terminal.contains("2606:1:2:3::10.11.12.13"))
        XCTAssertTrue(encoded.contains("2001:db8:2606:1:2::x"))
        XCTAssertTrue(terminal.contains("2001:db8:2606:1:2::x"))
        XCTAssertTrue(encoded.contains("fd00:2001:db8:2606:1:2::x"))
        XCTAssertTrue(terminal.contains("fd00:2001:db8:2606:1:2::x"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x.443"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x.443"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x.8080"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x.8080"))
        XCTAssertTrue(encoded.contains("fe80::1.x.x.x.x.65535"))
        XCTAssertTrue(terminal.contains("fe80::1.x.x.x.x.65535"))
        XCTAssertTrue(encoded.contains("fe80::88.198.45.x.443"))
        XCTAssertTrue(terminal.contains("fe80::88.198.45.x.443"))
        XCTAssertTrue(encoded.contains("88.198.45.x.443"))
        XCTAssertTrue(terminal.contains("88.198.45.x.443"))
        XCTAssertTrue(encoded.contains("192.168.1.10.443"))
        XCTAssertTrue(terminal.contains("192.168.1.10.443"))
        XCTAssertTrue(encoded.contains("104.16.123.96.443"))
        XCTAssertTrue(terminal.contains("104.16.123.96.443"))
        XCTAssertTrue(encoded.contains("fe80::1.104.16.123.96"))
        XCTAssertTrue(terminal.contains("fe80::1.104.16.123.96"))
        XCTAssertTrue(encoded.contains("fe80::1.10.0.0.1.443"))
        XCTAssertTrue(terminal.contains("fe80::1.10.0.0.1.443"))
        XCTAssertFalse(encoded.contains("1.11.2.3.4a1.5.6.7.8"))
        XCTAssertFalse(terminal.contains("1.11.2.3.4a1.5.6.7.8"))
        XCTAssertFalse(encoded.contains("88.198.45.19.443"))
        XCTAssertFalse(terminal.contains("88.198.45.19.443"))
        XCTAssertFalse(encoded.contains("88.198.45.19.8080"))
        XCTAssertFalse(terminal.contains("88.198.45.19.8080"))
        XCTAssertFalse(encoded.contains("88.198.45.19.65535"))
        XCTAssertFalse(terminal.contains("88.198.45.19.65535"))
        XCTAssertFalse(encoded.contains("::ffff:88.104.16.123.96"))
        XCTAssertFalse(terminal.contains("::ffff:88.104.16.123.96"))
        XCTAssertFalse(encoded.contains("::ffff:88.10.45.19.80"))
        XCTAssertFalse(terminal.contains("::ffff:88.10.45.19.80"))
        XCTAssertFalse(encoded.contains("8.8.8.8.53"))
        XCTAssertFalse(terminal.contains("8.8.8.8.53"))
        XCTAssertTrue(encoded.contains("::ffff:88.104.16.x.96"))
        XCTAssertTrue(terminal.contains("::ffff:88.104.16.x.96"))
        XCTAssertTrue(encoded.contains("::ffff:88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("::ffff:88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("0:0:0:0:0:ffff:88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("0:0:0:0:0:ffff:88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("64:ff9b::88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("64:ff9b::88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("::88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("::88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("web::ffff:88.10.45.x.80"))
        XCTAssertTrue(terminal.contains("web::ffff:88.10.45.x.80"))
        XCTAssertTrue(encoded.contains("::ffff:10.0.0.1.80"))
        XCTAssertTrue(terminal.contains("::ffff:10.0.0.1.80"))
        XCTAssertTrue(encoded.contains("::ffff:104.16.123.96.80"))
        XCTAssertTrue(terminal.contains("::ffff:104.16.123.96.80"))
        XCTAssertTrue(encoded.contains("::ffff:88.10.45.x.x.x.x.x.1"))
        XCTAssertTrue(terminal.contains("::ffff:88.10.45.x.x.x.x.x.1"))
        XCTAssertTrue(encoded.contains("::ffff:88.10.45.x.10.0.0.1.80"))
        XCTAssertTrue(terminal.contains("::ffff:88.10.45.x.10.0.0.1.80"))
        XCTAssertTrue(encoded.contains("::ffff:10.x.x.x.x"))
        XCTAssertTrue(terminal.contains("::ffff:10.x.x.x.x"))
        XCTAssertTrue(encoded.contains("8.8.8.x.53"))
        XCTAssertTrue(terminal.contains("8.8.8.x.53"))
        XCTAssertTrue(encoded.contains("88.198.45.x.80"))
        XCTAssertTrue(terminal.contains("88.198.45.x.80"))
        XCTAssertTrue(encoded.contains("88.198.45.x.22"))
        XCTAssertTrue(terminal.contains("88.198.45.x.22"))
        XCTAssertTrue(encoded.contains("88.198.45.x.123"))
        XCTAssertTrue(terminal.contains("88.198.45.x.123"))
        XCTAssertTrue(encoded.contains("1.1.1.1.53"))
        XCTAssertTrue(terminal.contains("1.1.1.1.53"))
        XCTAssertTrue(encoded.contains("192.168.1.10.53"))
        XCTAssertTrue(terminal.contains("192.168.1.10.53"))
        XCTAssertTrue(encoded.contains("104.16.123.96.80"))
        XCTAssertTrue(terminal.contains("104.16.123.96.80"))
        XCTAssertFalse(encoded.contains("2a01::dead"))
        XCTAssertFalse(terminal.contains("2a01::dead"))
        XCTAssertFalse(encoded.contains("2a01:0:dead"))
        XCTAssertFalse(terminal.contains("2a01:0:dead"))
        XCTAssertTrue(encoded.contains("2a01:4f8:c010::x.extra"))
        XCTAssertTrue(terminal.contains("2a01:4f8:c010::x.extra"))
        XCTAssertFalse(encoded.contains("10.11.12.13corp"))
        XCTAssertFalse(terminal.contains("10.11.12.13corp"))
        XCTAssertFalse(encoded.contains("10.11.12.13dead"))
        XCTAssertFalse(terminal.contains("10.11.12.13dead"))
        XCTAssertFalse(encoded.contains("88.198.45.19c"))
        XCTAssertFalse(terminal.contains("88.198.45.19c"))
        XCTAssertFalse(encoded.contains("2222:2606:4700::x:abcd"))
        XCTAssertFalse(terminal.contains("2222:2606:4700::x:abcd"))
        XCTAssertTrue(encoded.contains("2a01:4f8:c010::xc.extra"))
        XCTAssertTrue(terminal.contains("2a01:4f8:c010::xc.extra"))
        XCTAssertTrue(encoded.contains("vpn-2a01:4f8:c010::xcorp"))
        XCTAssertTrue(terminal.contains("vpn-2a01:4f8:c010::xcorp"))
        XCTAssertTrue(encoded.contains("vpn-2a01:4f8:c010::xdead"))
        XCTAssertTrue(terminal.contains("vpn-2a01:4f8:c010::xdead"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1..."))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1..."))
        XCTAssertTrue(encoded.contains("2001:db8:2606:4700:4700::1..."))
        XCTAssertTrue(terminal.contains("2001:db8:2606:4700:4700::1..."))
        XCTAssertFalse(encoded.contains("3333:1111:eeee::x"))
        XCTAssertFalse(terminal.contains("3333:1111:eeee::x"))
        XCTAssertFalse(encoded.contains("2bad:dead:beef"))
        XCTAssertFalse(terminal.contains("2bad:dead:beef"))
        XCTAssertFalse(encoded.contains("2606:4700:3333::x"))
        XCTAssertFalse(terminal.contains("2606:4700:3333::x"))
        XCTAssertFalse(encoded.contains("3a01:4f8:c010:1111"))
        XCTAssertFalse(terminal.contains("3a01:4f8:c010:1111"))
        XCTAssertTrue(encoded.contains("2a01:4f8:c010::x"))
        XCTAssertTrue(terminal.contains("2a01:4f8:c010::x"))
        XCTAssertFalse(encoded.contains("10.11.12.992fa"))
        XCTAssertFalse(terminal.contains("10.11.12.992fa"))
        XCTAssertFalse(encoded.contains("10.11.12.01fa"))
        XCTAssertFalse(terminal.contains("10.11.12.01fa"))
        XCTAssertFalse(encoded.contains("10.11.12.9999"))
        XCTAssertFalse(terminal.contains("10.11.12.9999"))
        XCTAssertTrue(encoded.contains("vpn-2a01:4f8:c010::x2fa"))
        XCTAssertTrue(terminal.contains("vpn-2a01:4f8:c010::x2fa"))
        XCTAssertTrue(encoded.contains("vpn-2a01:4f8:c010::xfa"))
        XCTAssertTrue(terminal.contains("vpn-2a01:4f8:c010::xfa"))
        XCTAssertTrue(encoded.contains("vpn-2a01:4f8:c010::x99"))
        XCTAssertTrue(terminal.contains("vpn-2a01:4f8:c010::x99"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1...next"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1...next"))
        XCTAssertTrue(encoded.contains("prev...fd00:2606:4700:4700::1...next"))
        XCTAssertTrue(terminal.contains("prev...fd00:2606:4700:4700::1...next"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.next"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.next"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.failed"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.failed"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.error"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.error"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.done"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.done"))
        XCTAssertTrue(encoded.contains("failed.fd00:2606:4700:4700::1"))
        XCTAssertTrue(terminal.contains("failed.fd00:2606:4700:4700::1"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.443"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.443"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1...2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1...2606:4700:4700::x"))
        XCTAssertTrue(encoded.contains("fd00:2606:4700:4700::1.2.2606:4700:4700::x"))
        XCTAssertTrue(terminal.contains("fd00:2606:4700:4700::1.2.2606:4700:4700::x"))
    }

    func testResolveProbeCredentialsAndElevatedCLILocation() {
        let env = ["SUDO_UID": "501", "SUDO_GID": "20"]
        let creds = SystemCommandRunner.resolveProbeCredentials(euid: 0, uid: 0, gid: 0, environment: env)
        if getpwuid(501) != nil {
            XCTAssertEqual(creds?.uid, 501)
            XCTAssertEqual(creds?.gid, 20)
        }
        let unpriv = SystemCommandRunner.resolveProbeCredentials(euid: 501, uid: 501, gid: 20, environment: [:])
        XCTAssertEqual(unpriv, ProbeCredentials(uid: 501, gid: 20))

        // Elevated discovery must NEVER accept Homebrew /usr/local paths or untrusted files.
        let brewOnly = TailscaleAudit.locateTailscaleCLI(
            elevated: true,
            exists: { $0 == "/opt/homebrew/bin/tailscale" },
            isTrusted: { _ in true }
        )
        XCTAssertNil(brewOnly)
        let untrustedApp = TailscaleAudit.locateTailscaleCLI(
            elevated: true,
            exists: { $0 == RouteVetMetadata.tailscaleAppCLI },
            isTrusted: { _ in false }
        )
        XCTAssertNil(untrustedApp)
        let trustedApp = TailscaleAudit.locateTailscaleCLI(
            elevated: true,
            exists: { $0 == RouteVetMetadata.tailscaleAppCLI },
            isTrusted: { $0 == RouteVetMetadata.tailscaleAppCLI }
        )
        XCTAssertEqual(trustedApp, RouteVetMetadata.tailscaleAppCLI)
    }
}
