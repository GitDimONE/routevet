import Darwin
import Foundation

public struct IPv4Prefix: Hashable, Comparable, Sendable, CustomStringConvertible {
    public let address: UInt32
    public let length: Int

    public static func parseAddress(_ value: String) -> UInt32? {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var number: UInt32 = 0
        for part in parts {
            guard let octet = UInt8(part), String(octet) == part else { return nil }
            number = (number << 8) | UInt32(octet)
        }
        return number
    }

    public static func format(_ address: UInt32) -> String {
        [24, 16, 8, 0].map { String((address >> $0) & 255) }.joined(separator: ".")
    }

    public init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let address = Self.parseAddress(String(parts[0])),
              let length = Int(parts[1]),
              (0...32).contains(length),
              String(length) == parts[1] else { return nil }
        self.init(address: address, length: length)
        guard self.address == address else { return nil }
    }

    public init(address: UInt32, length: Int) {
        self.length = length
        self.address = length == 0 ? 0 : address & (UInt32.max << (32 - length))
    }

    public var description: String { "\(Self.format(address))/\(length)" }

    public func contains(_ value: UInt32) -> Bool {
        Self(address: value, length: length) == self
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        (lhs.address, lhs.length) < (rhs.address, rhs.length)
    }

    public static let privateLAN: [IPv4Prefix] = parse([
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ])

    public static let special: [IPv4Prefix] = parse([
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ])

    private static let tailnetPrefix = IPv4Prefix("100.64.0.0/10")!

    private static func parse(_ constants: [String]) -> [IPv4Prefix] {
        constants.compactMap { IPv4Prefix($0) }
    }

    public static func isPublic(_ address: UInt32) -> Bool {
        !special.contains { $0.contains(address) }
    }

    public static func isPublic(_ text: String) -> Bool {
        guard let address = parseAddress(text) else { return false }
        return isPublic(address)
    }

    public static func isTailnet(_ text: String) -> Bool {
        guard let address = parseAddress(text) else { return false }
        return tailnetPrefix.contains(address)
    }
}

public enum AddressClassification {
    private static let knownPublicTargets: Set<String> = [
        RouteVetMetadata.ipv4WitnessAddress,
        RouteVetMetadata.ipv4UpperWitnessAddress,
        RouteVetMetadata.ipv6WitnessAddress,
        RouteVetMetadata.fallbackDNSServer,
    ]

    private static let knownPublicTargetIPv4s: Set<UInt32> = Set(
        knownPublicTargets.compactMap { IPv4Prefix.parseAddress($0) }
    )

    private enum ColonPrefixKind {
        case strictMappedIPv4
        case dirtyMappedIPv4
        case otherIPv6
    }

    private static func classifyColonPrefix(
        before runStart: String.UnicodeScalarIndex,
        in scalars: String.UnicodeScalarView
    ) -> ColonPrefixKind {
        guard runStart > scalars.startIndex,
              scalars[scalars.index(before: runStart)] == colonScalar else {
            return .otherIPv6
        }
        var prefixStart = runStart
        var steps = 0
        while prefixStart > scalars.startIndex && steps < 64 {
            let prev = scalars.index(before: prefixStart)
            let s = scalars[prev]
            guard isASCIIHexScalar(s) || s == colonScalar else { break }
            prefixStart = prev
            steps += 1
        }
        let lowerPrefix = String(scalars[prefixStart..<runStart]).lowercased()
        let hasCleanLeftBoundary: Bool
        if prefixStart == scalars.startIndex {
            hasCleanLeftBoundary = true
        } else {
            let prev = scalars[scalars.index(before: prefixStart)]
            let isWordOrSep = isASCIIHexScalar(prev) || isNonHexASCIILetter(prev)
                || prev == colonScalar || prev == dotScalar || prev.value == 95
            hasCleanLeftBoundary = !isWordOrSep
        }
        func matchesRFCIPv4Prefix(_ candidate: String, allowCompatible: Bool) -> Bool {
            guard let bytes = ipv6Bytes(candidate + "0.0.0.0"), bytes.count == 16 else { return false }
            let isMapped = bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff
            let isTranslated = bytes[0..<8].allSatisfy({ $0 == 0 }) && bytes[8] == 0xff && bytes[9] == 0xff && bytes[10] == 0 && bytes[11] == 0
            let isNAT64 = bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b && bytes[4..<12].allSatisfy({ $0 == 0 })
            let isCompatible = allowCompatible && bytes[0..<12].allSatisfy({ $0 == 0 })
            return isMapped || isTranslated || isNAT64 || isCompatible
        }
        if matchesRFCIPv4Prefix(lowerPrefix, allowCompatible: true) {
            return hasCleanLeftBoundary ? .strictMappedIPv4 : .dirtyMappedIPv4
        }
        func isNonCompatibleNonPublicCandidate(_ candidate: String) -> Bool {
            let canHoldIPv4 = ipv6Bytes(candidate + "0.0.0.0") != nil
            let probe = candidate + (canHoldIPv4 ? "0" : "1")
            guard let bytes = ipv6Bytes(probe), bytes.count == 16,
                  !bytes.allSatisfy({ $0 == 0 }) else { return false }
            return isAuthenticNonPublicIPv6(probe)
        }
        let lpScalars = lowerPrefix.unicodeScalars
        var isNonCompatibleNonPublicPrefix = hasCleanLeftBoundary && isNonCompatibleNonPublicCandidate(lowerPrefix)
        if !isNonCompatibleNonPublicPrefix {
            var authIdx = lpScalars.startIndex
            while authIdx < lpScalars.endIndex {
                let nextIdx = lpScalars.index(after: authIdx)
                if lpScalars[authIdx] == colonScalar && nextIdx < lpScalars.endIndex {
                    let afterColon = String(lpScalars[nextIdx...])
                    if isNonCompatibleNonPublicCandidate(afterColon) {
                        isNonCompatibleNonPublicPrefix = true
                        break
                    }
                    if lpScalars[nextIdx] == colonScalar {
                        let fromDoubleColon = String(lpScalars[authIdx...])
                        if isNonCompatibleNonPublicCandidate(fromDoubleColon) {
                            isNonCompatibleNonPublicPrefix = true
                            break
                        }
                    }
                }
                authIdx = nextIdx
            }
        }
        let allowCompatibleSuffix = !isNonCompatibleNonPublicPrefix
        var scanIdx = lpScalars.startIndex
        while scanIdx < lpScalars.endIndex {
            let nextIdx = lpScalars.index(after: scanIdx)
            if lpScalars[scanIdx] == colonScalar {
                if nextIdx < lpScalars.endIndex {
                    let afterColon = String(lpScalars[nextIdx...])
                    if matchesRFCIPv4Prefix(afterColon, allowCompatible: allowCompatibleSuffix) {
                        return .dirtyMappedIPv4
                    }
                }
                if nextIdx < lpScalars.endIndex && lpScalars[nextIdx] == colonScalar {
                    let fromDoubleColon = String(lpScalars[scanIdx...])
                    if matchesRFCIPv4Prefix(fromDoubleColon, allowCompatible: allowCompatibleSuffix) {
                        return .dirtyMappedIPv4
                    }
                }
            }
            scanIdx = nextIdx
        }
        return .otherIPv6
    }

    private static func applyScalarReplacements(
        to text: String,
        replacements: [(range: Range<String.UnicodeScalarIndex>, value: String)]
    ) -> String {
        guard !replacements.isEmpty else { return text }
        let utf8 = text.utf8
        var bytes: [UInt8] = []
        bytes.reserveCapacity(utf8.count)
        var cursor = utf8.startIndex
        for item in replacements {
            let lower = item.range.lowerBound
            if cursor < lower {
                bytes.append(contentsOf: utf8[cursor..<lower])
            }
            bytes.append(contentsOf: item.value.utf8)
            cursor = item.range.upperBound
        }
        if cursor < utf8.endIndex {
            bytes.append(contentsOf: utf8[cursor..<utf8.endIndex])
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func isMaskablePublicIPv4(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8) -> Bool {
        let addr = (UInt32(b0) << 24) | (UInt32(b1) << 16) | (UInt32(b2) << 8) | UInt32(b3)
        return IPv4Prefix.isPublic(addr) && !knownPublicTargetIPv4s.contains(addr)
    }

    private static func parseDecimalOctet(
        _ slice: Substring.UnicodeScalarView
    ) -> UInt8? {
        guard !slice.isEmpty, slice.count <= 3 else { return nil }
        if slice.count > 1 && slice[slice.startIndex].value == 48 { return nil }
        var value = 0
        for s in slice {
            guard isASCIIDigitScalar(s) else { return nil }
            value = value * 10 + Int(s.value - 48)
        }
        return value <= 255 ? UInt8(value) : nil
    }

    private static func parsePortNumber(
        _ slice: Substring.UnicodeScalarView
    ) -> Int? {
        guard !slice.isEmpty, slice.count <= 5 else { return nil }
        if slice.count > 1 && slice[slice.startIndex].value == 48 { return nil }
        var value = 0
        for s in slice {
            guard isASCIIDigitScalar(s) else { return nil }
            value = value * 10 + Int(s.value - 48)
        }
        return (0...65535).contains(value) ? value : nil
    }

    public static func validIPv4(_ address: String) -> Bool {
        IPv4Prefix.parseAddress(address) != nil
    }

    public static func canonicalIPv6(_ address: String) -> String? {
        let stripped = address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
        guard !stripped.isEmpty, !stripped.utf8.contains(0) else { return nil }
        var parsed = in6_addr()
        guard inet_pton(AF_INET6, stripped, &parsed) == 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &parsed, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    public static func canonicalIP(_ address: String) -> String {
        let parts = address.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
        let bare = String(parts[0])
        if validIPv4(bare) { return address }
        if let v6 = canonicalIPv6(bare) {
            return parts.count == 2 ? "\(v6)%\(parts[1])" : v6
        }
        return address
    }

    public static func ipv6Bytes(_ address: String) -> [UInt8]? {
        let stripped = address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
        var parsed = in6_addr()
        guard inet_pton(AF_INET6, stripped, &parsed) == 1 else { return nil }
        return withUnsafeBytes(of: parsed) { Array($0) }
    }

    /// Global unicast IPv6 (`2000::/3`), excluding documentation prefix `2001:db8::/32`.
    public static func publicGlobalIPv6(_ value: String) -> String? {
        guard let canonical = canonicalIPv6(value),
              let bytes = ipv6Bytes(canonical),
              bytes.count == 16 else { return nil }
        let firstWord = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        guard firstWord & 0xe000 == 0x2000 else { return nil }
        if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8 {
            return nil
        }
        return canonical
    }

    public static func isLoopback(_ address: String) -> Bool {
        if let v4 = IPv4Prefix.parseAddress(address) {
            return v4 >> 24 == 127
        }
        guard let bytes = ipv6Bytes(address) else { return false }
        return bytes.dropLast().allSatisfy { $0 == 0 } && bytes[15] == 1
    }

    public static func isLinkLocal(_ address: String) -> Bool {
        if let v4 = IPv4Prefix.parseAddress(address) {
            return v4 >> 16 == 0xa9fe
        }
        guard let bytes = ipv6Bytes(address) else { return false }
        return bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
    }

    public static func isMulticast(_ address: String) -> Bool {
        if let v4 = IPv4Prefix.parseAddress(address) {
            return (v4 >> 28) == 0xe
        }
        guard let bytes = ipv6Bytes(address) else { return false }
        return bytes[0] == 0xff
    }

    public static func isUnspecified(_ address: String) -> Bool {
        if let v4 = IPv4Prefix.parseAddress(address) {
            return v4 == 0
        }
        guard let bytes = ipv6Bytes(address) else { return false }
        return bytes.allSatisfy { $0 == 0 }
    }

    public static func isPublicIP(_ address: String) -> Bool {
        if IPv4Prefix.parseAddress(address) != nil {
            return IPv4Prefix.isPublic(address)
        }
        return publicGlobalIPv6(address) != nil
    }

    /// Masks public non-witness IPv4 addresses to `/24` (`a.b.c.x`) and public non-witness IPv6 to `/48` (`h1:h2:h3::x`).
    public static func maskIP(_ address: String, showFull: Bool) -> String {
        guard !showFull else { return address }
        let parts = address.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
        let bare = String(parts[0])
        let zone = parts.count == 2 ? "%\(parts[1])" : ""
        if let canonical = canonicalIPv6(bare), knownPublicTargets.contains(canonical) {
            return canonical + zone
        }
        if knownPublicTargets.contains(bare) {
            return bare + zone
        }
        if IPv4Prefix.parseAddress(bare) != nil {
            guard IPv4Prefix.isPublic(bare) else { return bare + zone }
            let octets = bare.split(separator: ".")
            guard octets.count == 4 else { return bare + zone }
            return "\(octets[0]).\(octets[1]).\(octets[2]).x"
        }
        if let bytes = ipv6Bytes(bare), publicGlobalIPv6(bare) != nil {
            let h0 = String((UInt16(bytes[0]) << 8) | UInt16(bytes[1]), radix: 16)
            let h1 = String((UInt16(bytes[2]) << 8) | UInt16(bytes[3]), radix: 16)
            let h2 = String((UInt16(bytes[4]) << 8) | UInt16(bytes[5]), radix: 16)
            return "\(h0):\(h1):\(h2)::x" + zone
        }
        return address
    }

    private static let colonScalar = UnicodeScalar(0x3A)!
    private static let dotScalar = UnicodeScalar(0x2E)!
    private static let lowercaseXScalar = UnicodeScalar(0x78)!
    private static let digit2Scalar = UnicodeScalar(0x32)!
    private static let digit3Scalar = UnicodeScalar(0x33)!

    private static func isASCIIHexScalar(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        return (v >= 48 && v <= 57) || (v >= 65 && v <= 70) || (v >= 97 && v <= 102)
    }

    private static func isASCIIDigitScalar(_ scalar: UnicodeScalar) -> Bool {
        scalar.value >= 48 && scalar.value <= 57
    }

    private static func isIPv6SpanScalar(_ scalar: UnicodeScalar) -> Bool {
        scalar == colonScalar || scalar == dotScalar || isASCIIHexScalar(scalar)
    }

    private static func authenticNonPublicTokenEnd(
        containing candStart: String.UnicodeScalarIndex,
        in scalars: String.UnicodeScalarView
    ) -> String.UnicodeScalarIndex? {
        var tokStart = candStart
        var count = 0
        while tokStart > scalars.startIndex {
            let prev = scalars.index(before: tokStart)
            let s = scalars[prev]
            guard isIPv6SpanScalar(s), s != dotScalar else { break }
            tokStart = prev
            count += 1
            if count > 51 { return nil }
        }
        var tokEnd = candStart
        var hitLengthCap = false
        while tokEnd < scalars.endIndex {
            let s = scalars[tokEnd]
            guard isIPv6SpanScalar(s) else { break }
            if s == dotScalar {
                let next = scalars.index(after: tokEnd)
                if next >= scalars.endIndex || !isASCIIDigitScalar(scalars[next]) {
                    break
                }
            }
            tokEnd = scalars.index(after: tokEnd)
            count += 1
            if count >= 51 {
                hitLengthCap = true
                break
            }
        }
        let rawTokStart = tokStart
        let rawTokEnd = tokEnd

        while tokEnd > tokStart && scalars[scalars.index(before: tokEnd)] == dotScalar {
            tokEnd = scalars.index(before: tokEnd)
        }
        while tokStart < tokEnd && scalars[tokStart] == dotScalar {
            tokStart = scalars.index(after: tokStart)
        }
        if tokStart < tokEnd && scalars[tokStart] == colonScalar {
            let next = scalars.index(after: tokStart)
            if next < tokEnd && scalars[next] != colonScalar {
                tokStart = next
            }
        }
        if tokEnd > tokStart && scalars[scalars.index(before: tokEnd)] == colonScalar {
            let prev = scalars.index(before: tokEnd)
            if prev > tokStart && scalars[scalars.index(before: prev)] != colonScalar {
                tokEnd = prev
            }
        }
        let hasDirtyLeft = tokStart == rawTokStart
            && tokStart > scalars.startIndex
            && isNonHexASCIILetter(scalars[scalars.index(before: tokStart)])
        let hasDirtyRight = tokEnd == rawTokEnd
            && tokEnd < scalars.endIndex
            && isNonHexASCIILetter(scalars[tokEnd])
        guard !hasDirtyLeft else { return nil }
        if !hitLengthCap && !hasDirtyRight && scalars.distance(from: tokStart, to: tokEnd) <= 45 {
            let sliceScalars = scalars[tokStart..<tokEnd]
            if sliceScalars.filter({ $0 == colonScalar }).count >= 2,
               isAuthenticNonPublicIPv6(String(sliceScalars)) {
                return rawTokEnd
            }
        }
        // Retry up to the first dot after candStart so netstat/prose suffixes
        // like "fd00:...::1.443" or "fd00:...::1.2.2606:..." keep the ULA intact,
        // unless any valid public IPv6 starting inside tokStart..<firstDot spans past firstDot.
        if let firstDot = scalars[candStart..<tokEnd].firstIndex(of: dotScalar),
           firstDot > candStart,
           scalars.distance(from: tokStart, to: firstDot) <= 45 {
            let prefixScalars = scalars[tokStart..<firstDot]
            if prefixScalars.filter({ $0 == colonScalar }).count >= 2,
               isAuthenticNonPublicIPv6(String(prefixScalars)) {
                var probePos = tokStart
                while probePos < firstDot {
                    guard let probeStart = findNextPublicIPv6Start(in: scalars, from: probePos, end: firstDot) else {
                        break
                    }
                    if let pubMatch = matchLongestPublicIPv6(from: probeStart, in: scalars),
                       pubMatch.matchEnd > firstDot {
                        return nil
                    }
                    probePos = scalars.index(probeStart, offsetBy: 5, limitedBy: firstDot) ?? firstDot
                }
                return firstDot
            }
        }
        return nil
    }

    private static func matchLongestPublicIPv6(
        from candStart: String.UnicodeScalarIndex,
        in scalars: String.UnicodeScalarView
    ) -> (matchEnd: String.UnicodeScalarIndex, resumeEnd: String.UnicodeScalarIndex, canonical: String, hostPart: String)? {
        var spanEnd = candStart
        var spanLen = 0
        var sawDoubleColon = false
        var prevWasColon = false
        var prevWasDoubleColonEnd = false
        while spanEnd < scalars.endIndex && spanLen < 64 && isIPv6SpanScalar(scalars[spanEnd]) {
            if scalars[spanEnd] == colonScalar {
                if prevWasColon {
                    if sawDoubleColon {
                        if !prevWasDoubleColonEnd {
                            spanEnd = scalars.index(before: spanEnd)
                        }
                        break
                    }
                    sawDoubleColon = true
                    prevWasDoubleColonEnd = true
                } else {
                    prevWasColon = true
                    prevWasDoubleColonEnd = false
                }
            } else {
                prevWasColon = false
                prevWasDoubleColonEnd = false
            }
            spanEnd = scalars.index(after: spanEnd)
            spanLen += 1
        }
        var windowEnd = spanEnd
        if windowEnd > candStart && scalars[scalars.index(before: windowEnd)] == colonScalar {
            let prev = scalars.index(before: windowEnd)
            if prev > candStart && scalars[scalars.index(before: prev)] != colonScalar {
                windowEnd = prev
            }
        }
        guard scalars[candStart..<windowEnd].filter({ $0 == colonScalar }).count >= 2 else {
            return nil
        }

        var candidateEnds: [String.UnicodeScalarIndex] = [windowEnd]
        var scanEnd = windowEnd
        while scanEnd > candStart {
            var idx = scanEnd
            var sepEnd: String.UnicodeScalarIndex?
            while idx > candStart {
                let prev = scalars.index(before: idx)
                if scalars[prev] == colonScalar {
                    sepEnd = idx
                    break
                }
                idx = prev
            }
            guard let foundSepEnd = sepEnd else { break }
            var sepStart = scalars.index(before: foundSepEnd)
            while sepStart > candStart && scalars[scalars.index(before: sepStart)] == colonScalar {
                sepStart = scalars.index(before: sepStart)
            }
            let afterSep = scalars[foundSepEnd..<scanEnd]
            // Walk all '.' positions right-to-left so embedded IPv4 with attached hex
            // suffixes (e.g. "...:10.11.12.13corp") and dotted suffixes stay strictly decreasing.
            var nextDotBound = scanEnd
            var dotScan = scanEnd
            while dotScan > foundSepEnd {
                let prev = scalars.index(before: dotScan)
                if scalars[prev] == dotScalar {
                    let afterDotStart = scalars.index(after: prev)
                    var digitsEnd = afterDotStart
                    var digitCount = 0
                    while digitsEnd < nextDotBound && digitCount < 3 && isASCIIDigitScalar(scalars[digitsEnd]) {
                        digitsEnd = scalars.index(after: digitsEnd)
                        digitCount += 1
                    }
                    // Try 3-, 2-, and 1-digit octet prefixes in decreasing order so
                    // invalid octets followed by digit-leading suffixes (e.g. ".992fa") retry cleanly.
                    var prefixEnd = digitsEnd
                    while prefixEnd > afterDotStart {
                        if prefixEnd < nextDotBound && !candidateEnds.contains(prefixEnd) {
                            candidateEnds.append(prefixEnd)
                        }
                        prefixEnd = scalars.index(before: prefixEnd)
                    }
                    if prev > foundSepEnd && !candidateEnds.contains(prev) {
                        candidateEnds.append(prev)
                    }
                    nextDotBound = prev
                }
                dotScan = prev
            }
            let leadEnd = afterSep.firstIndex(of: dotScalar) ?? scanEnd
            if scalars.distance(from: foundSepEnd, to: leadEnd) > 4 {
                let cappedEnd = scalars.index(foundSepEnd, offsetBy: 4)
                if !candidateEnds.contains(cappedEnd) {
                    candidateEnds.append(cappedEnd)
                }
            }
            if scalars.distance(from: sepStart, to: foundSepEnd) >= 2 {
                let doubleColonEnd = scalars.index(sepStart, offsetBy: 2)
                if doubleColonEnd > candStart && !candidateEnds.contains(doubleColonEnd) {
                    candidateEnds.append(doubleColonEnd)
                }
            }
            if sepStart > candStart && !candidateEnds.contains(sepStart) {
                candidateEnds.append(sepStart)
            }
            scanEnd = sepStart
        }

        for candEnd in candidateEnds where candStart < candEnd {
            let sliceScalars = scalars[candStart..<candEnd]
            guard sliceScalars.filter({ $0 == colonScalar }).count >= 2 else { continue }
            let slice = String(sliceScalars)

            if let canonical = publicGlobalIPv6(slice) {
                return (candEnd, candEnd, canonical, slice)
            }

            // Port suffix on an 8-group IPv6 literal (e.g. ...:1234:443).
            if let colon = sliceScalars.lastIndex(of: colonScalar) {
                let suffix = sliceScalars[sliceScalars.index(after: colon)...]
                if (1...5).contains(suffix.count),
                   suffix.allSatisfy(isASCIIDigitScalar),
                   let port = Int(String(suffix)), (0...65535).contains(port),
                   colon > sliceScalars.startIndex {
                    let hostPart = String(sliceScalars[..<colon])
                    if let canonical = publicGlobalIPv6(hostPart) {
                        let hostEnd = scalars.index(candStart, offsetBy: hostPart.unicodeScalars.count)
                        return (hostEnd, hostEnd, canonical, hostPart)
                    }
                }
            }
        }
        return nil
    }

    /// Finds the next candidate start of a `2000::/3` IPv6 literal (`[23][0-9A-Fa-f]{3}:`).
    private static func findNextPublicIPv6Start(
        in scalars: String.UnicodeScalarView,
        from pos: String.UnicodeScalarIndex,
        end: String.UnicodeScalarIndex
    ) -> String.UnicodeScalarIndex? {
        var idx = pos
        var hexRunLen = 0
        while idx < end {
            let s = scalars[idx]
            if s == colonScalar {
                if hexRunLen >= 4 {
                    let candStart = scalars.index(idx, offsetBy: -4)
                    let lead = scalars[candStart]
                    if lead == digit2Scalar || lead == digit3Scalar {
                        return candStart
                    }
                }
                hexRunLen = 0
            } else if isASCIIHexScalar(s) {
                hexRunLen += 1
            } else {
                hexRunLen = 0
            }
            idx = scalars.index(after: idx)
        }
        return nil
    }

    private static func isNonHexASCIILetter(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        return (v >= 71 && v <= 90) || (v >= 103 && v <= 122)
    }

    private static func isAuthenticNonPublicIPv6(_ value: String) -> Bool {
        guard let canonical = canonicalIPv6(value),
              let bytes = ipv6Bytes(canonical),
              bytes.count == 16 else { return false }
        let isLoopback = bytes.dropLast().allSatisfy { $0 == 0 } && bytes[15] == 1
        let isUnspecified = bytes.allSatisfy { $0 == 0 }
        let isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
        let isULA = (bytes[0] & 0xfe) == 0xfc
        let isMulticast = bytes[0] == 0xff
        let isDoc = bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8
        return isLoopback || isUnspecified || isLinkLocal || isULA || isMulticast || isDoc
    }

    private static func maskIPv6Literals(in text: String) -> String {
        let scalars = text.unicodeScalars
        var replacements: [(range: Range<String.UnicodeScalarIndex>, value: String)] = []
        var curStart = scalars.startIndex

        while curStart < scalars.endIndex {
            guard let candStart = findNextPublicIPv6Start(in: scalars, from: curStart, end: scalars.endIndex) else {
                break
            }
            if let skipEnd = authenticNonPublicTokenEnd(containing: candStart, in: scalars) {
                curStart = skipEnd
                continue
            }
            guard let finalMatch = matchLongestPublicIPv6(from: candStart, in: scalars) else {
                curStart = scalars.index(candStart, offsetBy: 5, limitedBy: scalars.endIndex) ?? scalars.endIndex
                continue
            }

            // Unconditionally merge overlapping public IPv6 chains via transitive closure
            // and redact the entire ambiguous span to the leading /48 so no competing split
            // can leak host hextets.
            var mergedEnd = finalMatch.matchEnd
            var extended = false
            if var extPos = scalars.index(candStart, offsetBy: 5, limitedBy: mergedEnd) {
                while extPos < mergedEnd {
                    let extSearchEnd = scalars.index(mergedEnd, offsetBy: 1, limitedBy: scalars.endIndex) ?? mergedEnd
                    guard let extStart = findNextPublicIPv6Start(in: scalars, from: extPos, end: extSearchEnd),
                          extStart < mergedEnd else {
                        break
                    }
                    if let extMatch = matchLongestPublicIPv6(from: extStart, in: scalars),
                       extMatch.matchEnd > mergedEnd {
                        mergedEnd = extMatch.matchEnd
                        extended = true
                    }
                    extPos = scalars.index(extStart, offsetBy: 5, limitedBy: mergedEnd) ?? mergedEnd
                }
            }
            if extended {
                let maskSource: String
                if let dcRange = finalMatch.hostPart.range(of: "::") {
                    let prefixBeforeDC = String(finalMatch.hostPart[..<dcRange.lowerBound])
                    let prefixGroups = prefixBeforeDC.split(separator: ":", omittingEmptySubsequences: true)
                    maskSource = prefixGroups.count >= 3 ? finalMatch.hostPart : (prefixBeforeDC + "::")
                } else {
                    maskSource = finalMatch.hostPart
                }
                replacements.append((candStart..<mergedEnd, maskIP(maskSource, showFull: false)))
                curStart = mergedEnd
                continue
            }

            let isWitness = knownPublicTargets.contains(finalMatch.canonical)
            let masked = maskIP(finalMatch.hostPart, showFull: false)
            let alreadyMasked = masked == finalMatch.hostPart + "x"
                && finalMatch.matchEnd < scalars.endIndex
                && scalars[finalMatch.matchEnd] == lowercaseXScalar
            if !isWitness && !alreadyMasked && masked != finalMatch.hostPart {
                replacements.append((candStart..<finalMatch.matchEnd, masked))
            }
            curStart = finalMatch.resumeEnd
        }

        return applyScalarReplacements(to: text, replacements: replacements)
    }

    private static func maskIPv4Literals(in text: String) -> String {
        let scalars = text.unicodeScalars
        var replacements: [(range: Range<String.UnicodeScalarIndex>, value: String)] = []
        var colonCountInToken = 0
        var idx = scalars.startIndex

        while idx < scalars.endIndex {
            let s = scalars[idx]
            if s == colonScalar {
                colonCountInToken += 1
                idx = scalars.index(after: idx)
                continue
            }
            if !isASCIIDigitScalar(s) {
                if s != dotScalar && !isASCIIHexScalar(s) {
                    colonCountInToken = 0
                }
                idx = scalars.index(after: idx)
                continue
            }

            // Parse one contiguous single-dot-separated decimal run.
            var parts: [Range<String.UnicodeScalarIndex>] = []
            while true {
                let segStart = idx
                while idx < scalars.endIndex && isASCIIDigitScalar(scalars[idx]) {
                    idx = scalars.index(after: idx)
                }
                parts.append(segStart..<idx)
                if idx < scalars.endIndex && scalars[idx] == dotScalar {
                    let afterDot = scalars.index(after: idx)
                    if afterDot < scalars.endIndex && isASCIIDigitScalar(scalars[afterDot]) {
                        idx = afterDot
                        continue
                    }
                }
                break
            }

            let isIPv6Context = colonCountInToken >= 2
            let k = parts.count
            if k >= 2 {
                colonCountInToken = 0
            }
            guard k >= 4 else { continue }
            let octets: [UInt8?] = parts.map { parseDecimalOctet(scalars[$0]) }

            if k == 4 {
                if let b0 = octets[0], let b1 = octets[1], let b2 = octets[2], let b3 = octets[3],
                   isMaskablePublicIPv4(b0, b1, b2, b3) {
                    replacements.append((parts[0].lowerBound..<parts[3].upperBound, "\(b0).\(b1).\(b2).x"))
                }
            } else if !isIPv6Context {
                var pos = 0
                while pos < k {
                    if octets[pos] == nil {
                        pos += 1
                        continue
                    }
                    let sStart = pos
                    while pos < k && octets[pos] != nil {
                        pos += 1
                    }
                    let sLen = pos - sStart
                    if sLen == 4 {
                        // Mask if this 4-octet sub-run ends the run or is followed by a valid port (0...65535);
                        // keeps "1.2.3.4.99999" untouched while masking "999.88.198.45.19",
                        // "88.198.45.19.443", and "dns:999.88.198.45.19.443".
                        if (pos == k || parsePortNumber(scalars[parts[pos]]) != nil),
                           let b0 = octets[sStart], let b1 = octets[sStart + 1],
                           let b2 = octets[sStart + 2], let b3 = octets[sStart + 3],
                           isMaskablePublicIPv4(b0, b1, b2, b3) {
                            replacements.append((parts[sStart].lowerBound..<parts[sStart + 3].upperBound, "\(b0).\(b1).\(b2).x"))
                        }
                    } else if sLen == 5 {
                        // Mask 5-part "<public_ipv4>.<low_port>" (e.g. "8.8.8.8.53", "dns:999.88.198.45.19.53"),
                        // while leaving 6+ part all-octet OIDs like "1.3.6.1.4.1" untouched.
                        if parsePortNumber(scalars[parts[sStart + 4]]) != nil,
                           let b0 = octets[sStart], let b1 = octets[sStart + 1],
                           let b2 = octets[sStart + 2], let b3 = octets[sStart + 3],
                           isMaskablePublicIPv4(b0, b1, b2, b3) {
                            replacements.append((parts[sStart].lowerBound..<parts[sStart + 3].upperBound, "\(b0).\(b1).\(b2).x"))
                        }
                    }
                }
            } else {
                let prefixKind = classifyColonPrefix(before: parts[0].lowerBound, in: scalars)
                if prefixKind == .strictMappedIPv4 || prefixKind == .dirtyMappedIPv4 {
                    if let b0 = octets[0], let b1 = octets[1], let b2 = octets[2], let b3 = octets[3],
                       isMaskablePublicIPv4(b0, b1, b2, b3) {
                        replacements.append((parts[0].lowerBound..<parts[3].upperBound, "\(b0).\(b1).\(b2).x"))
                        if k >= 8 {
                            var maxTailEnd: Int?
                            for i in 4...(k - 4) {
                                if let t0 = octets[i], let t1 = octets[i + 1], let t2 = octets[i + 2], let t3 = octets[i + 3],
                                   isMaskablePublicIPv4(t0, t1, t2, t3) {
                                    maxTailEnd = i + 3
                                }
                            }
                            if let maxTail = maxTailEnd {
                                replacements.append((parts[4].lowerBound..<parts[maxTail].upperBound, "x.x.x.x"))
                            }
                        }
                        continue
                    } else if prefixKind == .strictMappedIPv4,
                              k == 5,
                              octets[0] != nil, octets[1] != nil, octets[2] != nil, octets[3] != nil,
                              parsePortNumber(scalars[parts[4]]) != nil {
                        continue
                    }
                }
                var maxPublicEnd: Int?
                for i in 1...(k - 4) {
                    if let b0 = octets[i], let b1 = octets[i + 1], let b2 = octets[i + 2], let b3 = octets[i + 3],
                       isMaskablePublicIPv4(b0, b1, b2, b3) {
                        maxPublicEnd = i + 3
                    }
                }
                if let maxIdx = maxPublicEnd {
                    replacements.append((parts[1].lowerBound..<parts[maxIdx].upperBound, "x.x.x.x"))
                } else if octets[4] == nil,
                          let b0 = octets[0], let b1 = octets[1], let b2 = octets[2], let b3 = octets[3],
                          isMaskablePublicIPv4(b0, b1, b2, b3) {
                    replacements.append((parts[0].lowerBound..<parts[3].upperBound, "\(b0).\(b1).\(b2).x"))
                }
            }
        }

        return applyScalarReplacements(to: text, replacements: replacements)
    }

    /// Scans free-form text and masks every public non-witness IPv4 or IPv6 literal.
    public static func maskIPsInText(_ text: String, showFull: Bool) -> String {
        guard !showFull, !text.isEmpty else { return text }
        let v6Masked = maskIPv6Literals(in: text)
        return maskIPv4Literals(in: v6Masked)
    }
}

public enum ReportSanitizer {
    /// Produces a sanitized report copy before either JSON or terminal rendering.
    public static func sanitize(_ report: AuditReport, showIPs: Bool) -> AuditReport {
        guard !showIPs else { return report }
        func m(_ ip: String?) -> String? {
            ip.map { AddressClassification.maskIP($0, showFull: false) }
        }
        func mt(_ text: String) -> String {
            AddressClassification.maskIPsInText(text, showFull: false)
        }

        let t = report.topology
        let cleanPF = t.pfSummary.map { pf in
            PFSummary(
                inspected: pf.inspected,
                requiresRootNote: pf.requiresRootNote.map(mt),
                infoReadSucceeded: pf.infoReadSucceeded,
                rulesReadSucceeded: pf.rulesReadSucceeded,
                statesReadSucceeded: pf.statesReadSucceeded,
                enabled: pf.enabled,
                filterHookState: pf.filterHookState,
                skippedInterfaces: pf.skippedInterfaces.map(mt),
                physicalBlockIPv4Present: pf.physicalBlockIPv4Present,
                physicalBlockIPv6Present: pf.physicalBlockIPv6Present,
                declaredAnchors: pf.declaredAnchors.map(mt),
                enforcingAnchors: pf.enforcingAnchors.map(mt),
                activeAnchors: pf.activeAnchors.map(mt),
                physicalStateCount: pf.physicalStateCount,
                globalStateCount: pf.globalStateCount
            )
        }

        let tClean = TopologySnapshot(
            physicalInterface: t.physicalInterface,
            allPhysicalInterfaces: t.allPhysicalInterfaces,
            physicalIPv4: m(t.physicalIPv4),
            physicalIPv4Addresses: t.physicalIPv4Addresses.map { AddressClassification.maskIP($0, showFull: false) },
            physicalGateway: m(t.physicalGateway),
            physicalIPv6Addresses: t.physicalIPv6Addresses.map { AddressClassification.maskIP($0, showFull: false) },
            physicalAddressesCollected: t.physicalAddressesCollected,
            hasScopedIPv4Default: t.hasScopedIPv4Default,
            hasUnscopedPhysicalIPv4Default: t.hasUnscopedPhysicalIPv4Default,
            publicIPv4Interface: t.publicIPv4Interface,
            publicIPv4UpperInterface: t.publicIPv4UpperInterface,
            publicIPv4SplitPrefix: t.publicIPv4SplitPrefix,
            magicDNSInterface: t.magicDNSInterface,
            ipv6DefaultInterface: t.ipv6DefaultInterface,
            ipv6WitnessInterface: t.ipv6WitnessInterface,
            ipv6PhysicalInterfaces: t.ipv6PhysicalInterfaces.map(mt),
            hasScopedIPv6DefaultOnPhysical: t.hasScopedIPv6DefaultOnPhysical,
            competingTunnelInterfaces: t.competingTunnelInterfaces,
            routeCollectionComplete: t.routeCollectionComplete,
            tunnelOwnerProcess: t.tunnelOwnerProcess.map(mt),
            activeVPNs: t.activeVPNs.map(mt),
            routeConflict: t.routeConflict.map(mt),
            pfSummary: cleanPF
        )

        let cleanChecks = report.checks.map { check in
            CheckResult(
                id: check.id,
                number: check.number,
                title: check.title,
                verdict: check.verdict,
                findings: check.findings.map { item in
                    EvidenceItem(
                        severity: item.severity,
                        summary: mt(item.summary),
                        detail: item.detail.map(mt)
                    )
                },
                nextAction: check.nextAction.map(mt)
            )
        }

        func sanitizeSocket(_ s: SocketLeakSample) -> SocketLeakSample {
            SocketLeakSample(
                proto: s.proto,
                processName: mt(s.processName),
                pid: s.pid,
                localAddress: AddressClassification.maskIP(s.localAddress, showFull: false),
                localInterface: s.localInterface.map(mt),
                foreignAddress: AddressClassification.maskIP(s.foreignAddress, showFull: false),
                foreignPort: s.foreignPort,
                deltaTxBytes: s.deltaTxBytes,
                isTunnelTransport: s.isTunnelTransport
            )
        }

        let cleanWatch = report.watch.map { w in
            WatchSummary(
                durationSeconds: w.durationSeconds,
                requestedSeconds: w.requestedSeconds,
                interruptedEarly: w.interruptedEarly,
                sampleCount: w.sampleCount,
                completedComparisons: w.completedComparisons,
                socketSampleFailures: w.socketSampleFailures,
                addressRefreshFailures: w.addressRefreshFailures,
                observedPhysicalInterfaces: w.observedPhysicalInterfaces.map(mt),
                leakedSockets: w.leakedSockets.map(sanitizeSocket),
                routeTransitions: w.routeTransitions.map(mt),
                dnsChanges: w.dnsChanges,
                wakeEvents: w.wakeEvents
            )
        }

        let cleanWake = report.wakeTest.map { wt in
            WakeTestResult(
                wakeDetected: wt.wakeDetected,
                timedOut: wt.timedOut,
                interrupted: wt.interrupted,
                observedDurationMs: wt.observedDurationMs,
                sampleCount: wt.sampleCount,
                completedComparisons: wt.completedComparisons,
                egressOpenedAfterWake: wt.egressOpenedAfterWake,
                egressOpenedInterfaces: wt.egressOpenedInterfaces.map(mt),
                unprobedPhysicalInterfaces: wt.unprobedPhysicalInterfaces.map(mt),
                observedPhysicalInterfaces: wt.observedPhysicalInterfaces.map(mt),
                routeFallbackWindowMs: wt.routeFallbackWindowMs,
                egressOpenWindowMs: wt.egressOpenWindowMs,
                leakWindowMs: wt.leakWindowMs,
                tunnelReassertedMs: wt.tunnelReassertedMs,
                leakedSockets: wt.leakedSockets.map(sanitizeSocket),
                socketSampleFailures: wt.socketSampleFailures,
                routeSampleFailures: wt.routeSampleFailures,
                probeFailures: wt.probeFailures,
                addressRefreshFailures: wt.addressRefreshFailures,
                events: wt.events.map { e in
                    WakeTimelineEvent(elapsedMs: e.elapsedMs, kind: e.kind, detail: mt(e.detail))
                }
            )
        }

        return AuditReport(
            timestampISO8601: report.timestampISO8601,
            host: report.host,
            topology: tClean,
            checks: cleanChecks,
            watch: cleanWatch,
            wakeTest: cleanWake
        )
    }
}
