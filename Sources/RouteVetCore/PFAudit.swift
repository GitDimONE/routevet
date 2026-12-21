import Foundation

public enum PFAudit {
    public static func inspect(
        runner: any CommandRunning,
        euid: uid_t = geteuid(),
        physicalInterface: String?,
        ipv6PhysicalInterfaces: [String]? = nil,
        tunnelInterface: String?
    ) -> PFSummary {
        guard euid == 0 else {
            return PFSummary(
                inspected: false,
                requiresRootNote: "PF inspection requires root: re-run with sudo routevet --inspect-pf (bypass probes drop to SUDO_UID)."
            )
        }

        let infoRes = try? runner.run("/sbin/pfctl", ["-s", "info"], timeout: 2)
        let rulesRes = try? runner.run("/sbin/pfctl", ["-sr"], timeout: 2)
        let ifacesRes = try? runner.run("/sbin/pfctl", ["-s", "Interfaces", "-v"], timeout: 2)
        let statesRes = try? runner.run("/sbin/pfctl", ["-ss"], timeout: 2)

        let infoOK = (infoRes?.status == 0) && (infoRes?.truncated == false)
        let rulesOK = (rulesRes?.status == 0) && (rulesRes?.truncated == false)
        let ifacesOK = (ifacesRes?.status == 0) && (ifacesRes?.truncated == false)
        let statesOK = (statesRes?.status == 0) && (statesRes?.truncated == false)

        let infoText = infoRes?.output ?? ""
        let rulesText = rulesRes?.output ?? ""
        let ifacesText = ifacesRes?.output ?? ""
        let statesText = statesRes?.output ?? ""

        let enabled: Bool? = infoOK ? parseEnabled(infoText) : nil
        let hookState: FilterHookState? = rulesOK ? parseFilterHookState(rulesText) : nil
        let skipped = ifacesOK ? parseSkippedInterfaces(ifacesText).sorted() : []
        let declared = rulesOK ? parseActiveAnchors(rulesText) : []

        var allEvaluationTargets: [String] = []
        if let physicalInterface, !physicalInterface.isEmpty {
            allEvaluationTargets.append(physicalInterface)
        }
        for iface in ipv6PhysicalInterfaces ?? [] where !iface.isEmpty && !allEvaluationTargets.contains(iface) {
            allEvaluationTargets.append(iface)
        }

        var enforcing: [String] = []
        var anchorReadComplete = rulesOK
        var activeAncestors = Set<String>()
        var anchorOutputCache: [String: String] = [:]
        var expandedAnchorCount = 0

        func expandRules(
            _ text: String,
            scopeFamily: String?,
            scopeInterface: String?,
            allowBlocks: Bool,
            depth: Int,
            ownerAnchor: String?
        ) -> [PFNode] {
            var nodes: [PFNode] = []
            for raw in text.components(separatedBy: .newlines) {
                let line = raw.trimmingCharacters(in: .whitespaces)
                guard !line.isEmpty else { continue }
                if let anchorRef = parseAnchorRule(line) {
                    guard !anchorRef.isInOnly else { continue }
                    if let sel = anchorRef.interfaceSelector {
                        if allEvaluationTargets.isEmpty {
                            if sel.isDisjoint(from: nil) { continue }
                        } else if allEvaluationTargets.allSatisfy({ sel.isDisjoint(from: $0) }) {
                            continue
                        }
                    }
                    let mergedFamily: String?
                    if let outer = scopeFamily, let inner = anchorRef.family {
                        if outer != inner { continue }
                        mergedFamily = outer
                    } else {
                        mergedFamily = anchorRef.family ?? scopeFamily
                    }
                    let mergedInterface: String?
                    if let outer = scopeInterface, let inner = anchorRef.interface {
                        if outer != inner { continue }
                        mergedInterface = outer
                    } else {
                        mergedInterface = anchorRef.interface ?? scopeInterface
                    }

                    guard let resolvedName = resolveAnchorPath(anchorRef.name, parent: ownerAnchor) else {
                        anchorReadComplete = false
                        continue
                    }

                    let childAllowBlocks = allowBlocks && !anchorRef.isNarrow
                    if ownerAnchor == nil && resolvedName == "com.apple/*" {
                        guard depth < 4 else {
                            anchorReadComplete = false
                            continue
                        }
                        guard let apple = try? runner.run("/sbin/pfctl", ["-a", "com.apple", "-sA"], timeout: 2),
                              apple.status == 0, !apple.truncated else {
                            anchorReadComplete = false
                            continue
                        }
                        let appleAllowBlocks = childAllowBlocks && (hookState == .compatible)
                        var wildcardChildren: [PFNode] = []
                        for sub in parseAnchorNames(apple.output, prefix: "com.apple")
                            where !sub.hasSuffix("/*") && sub != "com.apple" {
                            let subNodes = expandNamedAnchor(
                                sub,
                                scopeFamily: mergedFamily,
                                scopeInterface: mergedInterface,
                                allowBlocks: appleAllowBlocks,
                                depth: depth + 1
                            )
                            if !subNodes.isEmpty {
                                wildcardChildren.append(.anchor(isQuick: false, scopeFamily: nil, scopeInterfaceSelector: nil, children: subNodes))
                            }
                        }
                        if !wildcardChildren.isEmpty {
                            nodes.append(.anchor(
                                isQuick: anchorRef.isQuick,
                                scopeFamily: anchorRef.family,
                                scopeInterfaceSelector: anchorRef.interfaceSelector,
                                children: wildcardChildren
                            ))
                        }
                    } else if !resolvedName.hasSuffix("/*") {
                        guard depth < 4 else {
                            anchorReadComplete = false
                            continue
                        }
                        let childNodes = expandNamedAnchor(
                            resolvedName,
                            scopeFamily: mergedFamily,
                            scopeInterface: mergedInterface,
                            allowBlocks: childAllowBlocks,
                            depth: depth + 1
                        )
                        if !childNodes.isEmpty {
                            nodes.append(.anchor(
                                isQuick: anchorRef.isQuick,
                                scopeFamily: anchorRef.family,
                                scopeInterfaceSelector: anchorRef.interfaceSelector,
                                children: childNodes
                            ))
                        }
                    } else {
                        let base = String(resolvedName.dropLast(2))
                        guard !base.isEmpty, depth < 4 else {
                            anchorReadComplete = false
                            continue
                        }
                        guard let listed = try? runner.run("/sbin/pfctl", ["-a", base, "-sA"], timeout: 2),
                              listed.status == 0, !listed.truncated else {
                            anchorReadComplete = false
                            continue
                        }
                        var wildcardChildren: [PFNode] = []
                        for sub in parseAnchorNames(listed.output, prefix: base)
                            where !sub.hasSuffix("/*") && sub != base {
                            let subNodes = expandNamedAnchor(
                                sub,
                                scopeFamily: mergedFamily,
                                scopeInterface: mergedInterface,
                                allowBlocks: childAllowBlocks,
                                depth: depth + 1
                            )
                            if !subNodes.isEmpty {
                                wildcardChildren.append(.anchor(isQuick: false, scopeFamily: nil, scopeInterfaceSelector: nil, children: subNodes))
                            }
                        }
                        if !wildcardChildren.isEmpty {
                            nodes.append(.anchor(
                                isQuick: anchorRef.isQuick,
                                scopeFamily: anchorRef.family,
                                scopeInterfaceSelector: anchorRef.interfaceSelector,
                                children: wildcardChildren
                            ))
                        }
                    }
                    continue
                }
                if line.hasPrefix("anchor ") {
                    // Unparsed anchor rule syntax: mark incomplete so we never silently drop reachable overrides.
                    anchorReadComplete = false
                    continue
                }
                if line.hasPrefix("block ") || line.hasPrefix("pass ") {
                    if allowBlocks, let ownerAnchor, !enforcing.contains(ownerAnchor) {
                        enforcing.append(ownerAnchor)
                    }
                    nodes.append(.rule(
                        line: line,
                        scopeFamily: scopeFamily,
                        scopeInterface: scopeInterface,
                        allowBlocks: allowBlocks
                    ))
                }
            }
            return nodes
        }

        func expandNamedAnchor(
            _ name: String,
            scopeFamily: String?,
            scopeInterface: String?,
            allowBlocks: Bool,
            depth: Int
        ) -> [PFNode] {
            guard !activeAncestors.contains(name) else {
                anchorReadComplete = false
                return []
            }
            guard expandedAnchorCount < 32 else {
                anchorReadComplete = false
                return []
            }
            expandedAnchorCount += 1
            let output: String
            if let cached = anchorOutputCache[name] {
                output = cached
            } else {
                guard let res = try? runner.run("/sbin/pfctl", ["-a", name, "-sr"], timeout: 2),
                      res.status == 0, !res.truncated else {
                    anchorReadComplete = false
                    return []
                }
                output = res.output
                anchorOutputCache[name] = output
            }
            activeAncestors.insert(name)
            defer { activeAncestors.remove(name) }
            return expandRules(
                output,
                scopeFamily: scopeFamily,
                scopeInterface: scopeInterface,
                allowBlocks: allowBlocks,
                depth: depth,
                ownerAnchor: name
            )
        }

        let effectiveAST: [PFNode] = rulesOK
            ? expandRules(
                rulesText,
                scopeFamily: nil,
                scopeInterface: nil,
                allowBlocks: true,
                depth: 0,
                ownerAnchor: nil
            )
            : []

        let physBlockV4: Bool? = {
            guard enabled == true, anchorReadComplete, ifacesOK, let physicalInterface else {
                return enabled == false ? false : nil
            }
            return evaluateApplicableOutboundBlock(
                nodes: effectiveAST,
                family: "inet",
                physicalInterface: physicalInterface,
                skippedInterfaces: Set(skipped)
            )
        }()
        let physBlockV6: Bool? = {
            guard enabled == true, anchorReadComplete, ifacesOK else {
                return enabled == false ? false : nil
            }
            var ipv6Targets: [String] = []
            for iface in ipv6PhysicalInterfaces ?? physicalInterface.map({ [$0] }) ?? [] where !iface.isEmpty {
                if !ipv6Targets.contains(iface) { ipv6Targets.append(iface) }
            }
            if ipv6Targets.isEmpty {
                return evaluateApplicableOutboundBlock(
                    nodes: effectiveAST,
                    family: "inet6",
                    physicalInterface: nil,
                    skippedInterfaces: Set(skipped)
                )
            }
            return ipv6Targets.allSatisfy {
                evaluateApplicableOutboundBlock(
                    nodes: effectiveAST,
                    family: "inet6",
                    physicalInterface: $0,
                    skippedInterfaces: Set(skipped)
                )
            }
        }()

        let stateCounts = statesOK
            ? parseStateCounts(statesText, physicalInterface: physicalInterface, tunnelInterface: tunnelInterface)
            : nil

        return PFSummary(
            inspected: true,
            infoReadSucceeded: infoOK,
            rulesReadSucceeded: anchorReadComplete,
            statesReadSucceeded: statesOK,
            enabled: enabled,
            filterHookState: hookState,
            skippedInterfaces: skipped,
            physicalBlockIPv4Present: physBlockV4,
            physicalBlockIPv6Present: physBlockV6,
            declaredAnchors: declared,
            enforcingAnchors: enforcing,
            activeAnchors: enforcing,
            physicalStateCount: stateCounts?.physical,
            globalStateCount: stateCounts?.global
        )
    }

    public static func parseEnabled(_ infoOutput: String) -> Bool? {
        for line in infoOutput.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("Status: Enabled") { return true }
            if trimmed.hasPrefix("Status: Disabled") { return false }
        }
        return nil
    }

    public static func parseFilterHookState(_ rulesOutput: String) -> FilterHookState {
        let lines = rulesOutput.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let pos = lines.firstIndex(where: {
            $0 == #"anchor "com.apple/*" all"#
                || $0 == #"anchor "com.apple/*""#
                || $0 == #"anchor "/com.apple/*" all"#
                || $0 == #"anchor "/com.apple/*""#
        }) else {
            return .missing
        }
        let normalizationOnly = lines[..<pos].allSatisfy {
            $0.isEmpty || $0.hasPrefix("scrub ") || $0.hasPrefix("scrub-anchor ")
        }
        return normalizationOnly ? .compatible : .precededByFilterRule
    }

    public static func parseSkippedInterfaces(_ interfacesOutput: String) -> Set<String> {
        Set(interfacesOutput.split(whereSeparator: \.isNewline).compactMap { line in
            let fields = line.split { $0.isWhitespace || "()[]<>,:=".contains($0) }
            guard let iface = fields.first,
                  fields.dropFirst().contains(where: { $0.lowercased() == "skip" }) else {
                return nil
            }
            return String(iface)
        })
    }

    public static func parseAnchorNames(_ output: String, prefix: String? = nil) -> [String] {
        var names: [String] = []
        for raw in output.split(whereSeparator: \.isNewline) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let normalized: String
            if let prefix, !trimmed.hasPrefix(prefix + "/"), trimmed != prefix {
                normalized = "\(prefix)/\(trimmed)"
            } else {
                normalized = trimmed
            }
            if !names.contains(normalized) {
                names.append(normalized)
            }
        }
        return names
    }

    public static func parseActiveAnchors(_ rulesOutput: String) -> [String] {
        var anchors: [String] = []
        for line in rulesOutput.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("anchor \"") else { continue }
            let after = trimmed.dropFirst("anchor \"".count)
            guard let quote = after.firstIndex(of: "\"") else { continue }
            let rawName = String(after[..<quote])
            let name = resolveAnchorPath(rawName, parent: nil) ?? rawName
            if !anchors.contains(name) { anchors.append(name) }
        }
        return anchors
    }

    private enum PFNode {
        case rule(line: String, scopeFamily: String?, scopeInterface: String?, allowBlocks: Bool)
        case anchor(isQuick: Bool, scopeFamily: String?, scopeInterfaceSelector: InterfaceSelector?, children: [PFNode])
    }

    private enum PFQuickKind {
        case none
        case anchor
        case rule
    }

    private enum PFBlockOutcome {
        case noMatch
        case block(PFQuickKind)
        case allow(PFQuickKind)
    }

    public static func resolveAnchorPath(_ rawName: String, parent: String?) -> String? {
        guard !rawName.isEmpty else { return nil }
        let components = rawName.split(separator: "/", omittingEmptySubsequences: false)
        if components.contains(where: { $0 == "." || $0 == ".." }) { return nil }
        if rawName.hasPrefix("/") {
            let trimmed = String(rawName.drop(while: { $0 == "/" }))
            return trimmed.isEmpty ? nil : trimmed
        }
        if let parent, !parent.isEmpty {
            return "\(parent)/\(rawName)"
        }
        return rawName
    }

    private enum InterfaceSelector {
        case single(String)
        case negated(String)
        case list([String])
        case unknown

        private static func isNonPhysical(_ iface: String) -> Bool {
            iface == "lo0" || RouteAudit.isTunnel(iface)
        }

        func isDisjoint(from physicalInterface: String?) -> Bool {
            switch self {
            case .single(let iface):
                if Self.isNonPhysical(iface) { return true }
                if let physicalInterface, iface != physicalInterface { return true }
                return false
            case .negated(let iface):
                return physicalInterface != nil && iface == physicalInterface
            case .list(let ifaces):
                return !ifaces.isEmpty && ifaces.allSatisfy { iface in
                    if iface.hasPrefix("!") { return false }
                    if Self.isNonPhysical(iface) { return true }
                    if let physicalInterface, iface != physicalInterface { return true }
                    return false
                }
            case .unknown:
                return false
            }
        }
    }

    private static func parseInterfaceSelector(_ tokens: [String], startIndex: Int) -> (selector: InterfaceSelector, nextIndex: Int)? {
        guard startIndex < tokens.count else { return nil }
        let tok = tokens[startIndex]
        if tok == "{" {
            var members: [String] = []
            var idx = startIndex + 1
            var closed = false
            while idx < tokens.count {
                let raw = tokens[idx]
                idx += 1
                if raw == "}" {
                    closed = true
                    break
                }
                if raw.hasSuffix("}") {
                    let item = String(raw.dropLast()).trimmingCharacters(in: CharacterSet(charactersIn: ","))
                    if !item.isEmpty { members.append(item) }
                    closed = true
                    break
                }
                let cleaned = raw.trimmingCharacters(in: CharacterSet(charactersIn: ","))
                if !cleaned.isEmpty { members.append(cleaned) }
            }
            if closed && !members.isEmpty {
                return (.list(members), idx)
            }
            return (.unknown, idx)
        }
        if tok.hasPrefix("{"), tok.hasSuffix("}") {
            let inner = String(tok.dropFirst().dropLast())
            let members = inner.split { $0 == "," || $0.isWhitespace }.map(String.init).filter { !$0.isEmpty }
            return members.isEmpty ? (.unknown, startIndex + 1) : (.list(members), startIndex + 1)
        }
        if tok == "!", startIndex + 1 < tokens.count {
            return (.negated(tokens[startIndex + 1]), startIndex + 2)
        }
        if tok.hasPrefix("!"), tok.count > 1 {
            return (.negated(String(tok.dropFirst())), startIndex + 1)
        }
        return (.single(tok), startIndex + 1)
    }

    private struct AnchorRuleReference {
        let name: String
        let family: String?
        let interface: String?
        let interfaceSelector: InterfaceSelector?
        let isInOnly: Bool
        let isNarrow: Bool
        let isQuick: Bool
    }

    private static func parseAnchorRule(_ line: String) -> AnchorRuleReference? {
        guard line.hasPrefix("anchor \"") else { return nil }
        let after = line.dropFirst("anchor \"".count)
        guard let quote = after.firstIndex(of: "\"") else { return nil }
        let name = String(after[..<quote])
        guard !name.isEmpty else { return nil }
        let tail = String(after[after.index(after: quote)...]).trimmingCharacters(in: .whitespaces)
        if tail.isEmpty || tail == "all" || tail == "from any to any" || tail == "from any to any all" {
            return AnchorRuleReference(
                name: name,
                family: nil,
                interface: nil,
                interfaceSelector: nil,
                isInOnly: false,
                isNarrow: false,
                isQuick: false
            )
        }
        let tokens = tail.split(whereSeparator: \.isWhitespace).map(String.init)
        var hasIn = false
        var hasOut = false
        var family: String?
        var interface: String?
        var interfaceSelector: InterfaceSelector?
        var isNarrow = false
        var isQuick = false
        var idx = 0
        while idx < tokens.count {
            let tok = tokens[idx]
            if tok == "all" {
                idx += 1
            } else if tok == "quick" {
                isQuick = true
                idx += 1
            } else if tok == "in" {
                hasIn = true
                idx += 1
            } else if tok == "out" {
                hasOut = true
                idx += 1
            } else if tok == "inet" || tok == "inet6" {
                family = tok
                idx += 1
            } else if tok == "on", let parsed = parseInterfaceSelector(tokens, startIndex: idx + 1) {
                interfaceSelector = parsed.selector
                if case .single(let singleIface) = parsed.selector {
                    interface = singleIface
                } else {
                    interface = nil
                    isNarrow = true
                }
                idx = parsed.nextIndex
            } else if tok == "from", idx + 1 < tokens.count {
                if tokens[idx + 1] != "any" { isNarrow = true }
                idx += 2
            } else if tok == "to", idx + 1 < tokens.count {
                if tokens[idx + 1] != "any" { isNarrow = true }
                idx += 2
            } else {
                isNarrow = true
                break
            }
        }
        return AnchorRuleReference(
            name: name,
            family: family,
            interface: interface,
            interfaceSelector: interfaceSelector,
            isInOnly: hasIn && !hasOut,
            isNarrow: isNarrow,
            isQuick: isQuick
        )
    }

    /// Evaluates whether the ruleset enforces a broad, unconditional outbound `block`
    /// covering `family` (`"inet"` or `"inet6"`) and `physicalInterface` under PF's
    /// top-to-bottom rule order (`quick` wins immediately; otherwise last match wins).
    public static func hasApplicableOutboundBlock(
        rules: String,
        family: String,
        physicalInterface: String?,
        skippedInterfaces: Set<String>
    ) -> Bool {
        let nodes = rules.components(separatedBy: .newlines).compactMap { raw -> PFNode? in
            let line = raw.trimmingCharacters(in: .whitespaces)
            return line.isEmpty ? nil : .rule(line: line, scopeFamily: nil, scopeInterface: nil, allowBlocks: true)
        }
        return evaluateApplicableOutboundBlock(
            nodes: nodes,
            family: family,
            physicalInterface: physicalInterface,
            skippedInterfaces: skippedInterfaces
        )
    }

    private static func stripTrailingLabel(_ raw: String) -> String {
        var line = raw.trimmingCharacters(in: .whitespaces)
        if let labelRange = line.range(of: " label \"", options: .backwards), line.hasSuffix("\"") {
            line = String(line[..<labelRange.lowerBound]).trimmingCharacters(in: .whitespaces)
        }
        return line
    }

    private static func isRootOnlyUserSpec(_ tokens: [String]) -> Bool {
        guard !tokens.isEmpty else { return false }
        var idx = 0
        let op: String?
        if ["=", "!=", "<", "<=", ">", ">=", "><", "<>"].contains(tokens[0]) {
            op = tokens[0]
            idx = 1
        } else {
            op = nil
        }
        let rest = Array(tokens[idx...])
        guard !rest.isEmpty else { return false }
        if op == nil || op == "=" {
            let cleaned = rest
                .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "{},")) }
                .filter { !$0.isEmpty }
            return !cleaned.isEmpty && cleaned.allSatisfy { $0 == "0" || $0 == "root" }
        }
        if op == "<", rest.count == 1, let limit = Int(rest[0]), limit <= 501 {
            return true
        }
        if op == "<=", rest.count == 1, let limit = Int(rest[0]), limit < 501 {
            return true
        }
        return false
    }

    private static func evaluatePassRule(
        _ rawLine: String,
        family: String,
        physicalInterface: String?,
        scopeFamily: String?,
        scopeInterface: String?
    ) -> (matches: Bool, isQuick: Bool) {
        let line = stripTrailingLabel(rawLine)
        let tokens = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard tokens.count >= 2, tokens[0] == "pass" else { return (false, false) }

        var isQuick = false
        var hasIn = false
        var hasOut = false
        var ruleFamily = scopeFamily
        var interfaceSelector: InterfaceSelector? = scopeInterface.map(InterfaceSelector.single)
        var userTokens: [String] = []
        var idx = 1

        while idx < tokens.count {
            let tok = tokens[idx]
            if tok == "log" {
                idx += 1
                if idx < tokens.count, tokens[idx].hasPrefix("(") {
                    while idx < tokens.count {
                        let part = tokens[idx]
                        idx += 1
                        if part.hasSuffix(")") { break }
                    }
                }
            } else if tok == "quick" {
                isQuick = true
                idx += 1
            } else if tok == "out" {
                hasOut = true
                idx += 1
            } else if tok == "in" {
                hasIn = true
                idx += 1
            } else if tok == "inet" || tok == "inet6" {
                if let outer = scopeFamily, outer != tok {
                    return (false, false)
                }
                ruleFamily = tok
                idx += 1
            } else if tok == "on", let parsed = parseInterfaceSelector(tokens, startIndex: idx + 1) {
                if let outer = scopeInterface,
                   case .single(let inner) = parsed.selector,
                   outer != inner {
                    return (false, false)
                }
                if let outer = scopeInterface,
                   case .negated(let excluded) = parsed.selector,
                   outer == excluded {
                    return (false, false)
                }
                interfaceSelector = parsed.selector
                idx = parsed.nextIndex
            } else if tok == "to", idx + 1 < tokens.count {
                idx += 2
            } else if tok == "from", idx + 1 < tokens.count {
                idx += 2
            } else if tok == "port", idx + 1 < tokens.count {
                let nextTok = tokens[idx + 1]
                if ["=", "!=", "<", "<=", ">", ">=", "><", "<>"].contains(nextTok), idx + 2 < tokens.count {
                    idx += 3
                } else {
                    idx += 2
                }
            } else if tok == "user", idx + 1 < tokens.count {
                idx += 1
                if tokens[idx] == "{" {
                    while idx < tokens.count {
                        let part = tokens[idx]
                        userTokens.append(part)
                        idx += 1
                        if part.contains("}") { break }
                    }
                } else if ["=", "!=", "<", "<=", ">", ">=", "><", "<>"].contains(tokens[idx]), idx + 1 < tokens.count {
                    userTokens.append(tokens[idx])
                    userTokens.append(tokens[idx + 1])
                    idx += 2
                } else {
                    userTokens.append(tokens[idx])
                    idx += 1
                }
            } else if tok == "group", idx + 1 < tokens.count {
                idx += 2
            } else if tok == "proto", idx + 1 < tokens.count {
                idx += 2
            } else if tok == "flags", idx + 1 < tokens.count {
                idx += 2
            } else if ["keep", "modulate", "synproxy", "no"].contains(tok), idx + 1 < tokens.count, tokens[idx + 1] == "state" {
                idx += 2
            } else {
                idx += 1
            }
        }

        if hasIn && !hasOut { return (false, false) }
        if let ruleFamily, ruleFamily != family { return (false, false) }
        if let interfaceSelector, interfaceSelector.isDisjoint(from: physicalInterface) {
            return (false, false)
        }
        if isRootOnlyUserSpec(userTokens) { return (false, false) }
        return (true, isQuick)
    }

    private static func evaluateNodes(
        _ nodes: [PFNode],
        family: String,
        physicalInterface: String?
    ) -> PFBlockOutcome {
        var current: PFBlockOutcome = .noMatch
        for node in nodes {
            switch node {
            case .anchor(let anchorQuick, let anchorFamily, let anchorIfaceSel, let children):
                if let anchorFamily, anchorFamily != family { continue }
                if let anchorIfaceSel, anchorIfaceSel.isDisjoint(from: physicalInterface) { continue }
                let childOutcome = evaluateNodes(children, family: family, physicalInterface: physicalInterface)
                switch childOutcome {
                case .noMatch:
                    continue
                case .allow(let kind):
                    if kind == .rule {
                        return .allow(.rule)
                    }
                    if anchorQuick {
                        return .allow(.anchor)
                    }
                    current = .allow(.none)
                case .block(let kind):
                    if kind == .rule {
                        return .block(.rule)
                    }
                    if anchorQuick {
                        return .block(.anchor)
                    }
                    current = .block(.none)
                }
            case .rule(let rawLine, let scopeFamily, let scopeInterface, let allowBlocks):
                let line = stripTrailingLabel(rawLine)
                if line.hasPrefix("pass ") {
                    let passResult = evaluatePassRule(
                        line,
                        family: family,
                        physicalInterface: physicalInterface,
                        scopeFamily: scopeFamily,
                        scopeInterface: scopeInterface
                    )
                    if passResult.matches {
                        if passResult.isQuick { return .allow(.rule) }
                        current = .allow(.none)
                    }
                    continue
                }
                guard allowBlocks, line.hasPrefix("block ") else { continue }
                let tokens = line.split(whereSeparator: \.isWhitespace).map(String.init)
                guard tokens.count >= 2 else { continue }
                var idx = 1
                var isQuick = false
                var hasOut = false
                var ruleFamily = scopeFamily
                var ruleInterface = scopeInterface
                var hasInvalidModifier = false
                while idx < tokens.count {
                    let tok = tokens[idx]
                    if ["drop", "return", "return-rst", "return-icmp", "log"].contains(tok) {
                        idx += 1
                    } else if tok == "quick" {
                        isQuick = true
                        idx += 1
                    } else if tok == "out" {
                        hasOut = true
                        idx += 1
                    } else if tok == "in" {
                        hasInvalidModifier = true
                        break
                    } else if tok == "inet" || tok == "inet6" {
                        if let outer = scopeFamily, outer != tok {
                            hasInvalidModifier = true
                            break
                        }
                        ruleFamily = tok
                        idx += 1
                    } else if tok == "on", let parsed = parseInterfaceSelector(tokens, startIndex: idx + 1) {
                        guard case .single(let iface) = parsed.selector else {
                            hasInvalidModifier = true
                            break
                        }
                        if let outer = scopeInterface, outer != iface {
                            hasInvalidModifier = true
                            break
                        }
                        ruleInterface = iface
                        idx = parsed.nextIndex
                    } else {
                        break
                    }
                }
                if hasInvalidModifier || !hasOut { continue }
                if let ruleFamily, ruleFamily != family { continue }
                if let ruleInterface {
                    guard let physicalInterface, ruleInterface == physicalInterface else { continue }
                }
                let tail = tokens[idx...].joined(separator: " ")
                if tail == "all" || tail == "from any to any" || tail == "from any to any all" {
                    if isQuick { return .block(.rule) }
                    current = .block(.none)
                }
            }
        }
        return current
    }

    private static func evaluateApplicableOutboundBlock(
        nodes: [PFNode],
        family: String,
        physicalInterface: String?,
        skippedInterfaces: Set<String>
    ) -> Bool {
        if let physicalInterface, skippedInterfaces.contains(physicalInterface) {
            return false
        }
        if case .block = evaluateNodes(nodes, family: family, physicalInterface: physicalInterface) {
            return true
        }
        return false
    }

    public static func hasOutboundIPv6Block(_ rulesOutput: String) -> Bool {
        hasApplicableOutboundBlock(rules: rulesOutput, family: "inet6", physicalInterface: nil, skippedInterfaces: [])
    }

    public static func parseStateCounts(
        _ statesOutput: String,
        physicalInterface: String?,
        tunnelInterface: String?
    ) -> (physical: Int, global: Int) {
        var physical = 0
        var global = 0
        for line in statesOutput.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 6, fields.contains("->") || fields.contains("<-") else { continue }
            let iface = fields[0]
            if iface == "lo0" || iface == tunnelInterface { continue }
            if iface == "all" {
                global += 1
            } else if physicalInterface == nil || iface == physicalInterface {
                physical += 1
            }
        }
        return (physical, global)
    }

    public static func parsePhysicalStateCount(
        _ statesOutput: String,
        physicalInterface: String?,
        tunnelInterface: String?
    ) -> Int {
        parseStateCounts(statesOutput, physicalInterface: physicalInterface, tunnelInterface: tunnelInterface).physical
    }
}
