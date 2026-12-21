# routevet

`routevet` is a lightweight, zero-dependency, read-only macOS CLI for auditing **network boundary and egress verification** posture on Darwin/XNU. It inspects how physical `enN` interfaces, IPv6 routes, `mDNSResponder` / scoped resolvers, and Tailscale or `utunN` exit paths behave—without installing a daemon, asking for `sudo` by default, or changing system configuration.

## Why macOS routes can bypass tunnels

Cross-platform leak testers usually check which recursive resolver answered an ordinary lookup. On macOS, exposure often lives in XNU routing and socket scoping:

1. **`RTF_IFSCOPE` (`I`) and split-prefix defaults (`0/1` + `128.0/1`):** A tunnel often sits *above* a surviving physical `enN` default gateway. Depending on PF policy, sockets bound with `IP_BOUND_IF(enN)`—or traffic sent during a brief tunnel drop—may leave directly over `enN`.
2. **Global unicast IPv6 on `enN`:** Dual-stack networks frequently assign `2000::/3` addresses and scoped `fe80::` default routers to `enN`. Without an applicable kernel PF `inet6` drop rule, IPv6 traffic may bypass IPv4-only tunnels.
3. **`mDNSResponder` and scoped DNS resolvers:** `scutil --dns` maintains separate global and interface-scoped resolver tables. Scoped entries on `enN` (and direct UDP/53 queries or TCP/853 port reachability over `enN`) can reveal bypass paths even when global `resolver #1` points at `100.100.100.100`.
4. **Tailscale exit-node fallback posture & XNU `pf.c` UID semantics:** Without a fail-closed PF boundary, disconnecting an exit node or restarting its daemon can fall open onto `enN` (inferred from current routing and PF posture; `routevet` does not disconnect or restart Tailscale). Conversely, when auditing PF with `sudo`, **active bypass probes drop back to a validated unprivileged UID (`>= 501`)**—probing as `uid 0` hits intentional root-socket transport rules in XNU `pf.c` and causes false positives.

## Install & Build

Requires macOS 13+ and Swift 6 (Xcode Command Line Tools).

```sh
swift build -c release
.build/release/routevet
```

(Standalone Homebrew tap packaging is planned separately.)

## Usage

```text
routevet [options]
  (default)             Instant 4-vector audit + 30s live watch (~35s; Ctrl-C prints early)
  --quick               Instant audit only (~5s, no live watch)
  --watch <sec>         Live enN/route/DNS watch duration (0-300, default: 30)
  --wake-test           Interactive sleep/wake post-wake loop (up to 15s post-wake, best-effort cadence)
  --wake-timeout <sec>  Max wait for sleep/wake transition (10-600, default: 180)
  --offline             Local OS forensics only (zero external packets)
  --inspect-pf          Read-only /dev/pf inspection (requires sudo; probes drop to SUDO_UID)
  --show-ips            Unmask public IPv4/IPv6 addresses in output
  --json                Machine-readable JSON report
  --no-color            Disable ANSI colors (also honors NO_COLOR and non-TTY stdout)
  -v, --version         Print version
  -h, --help            Print help
```

## Example Output

```text
routevet 0.1.0 — macOS Network Boundary & Egress Audit
Host: macOS 27.2 (arm64) · uid=501 (unprivileged) · mode=live+watch(30s) · IPs=masked(/24,/48)

Topology
  Physical uplink : en0 (192.168.1.42 via 192.168.1.1) [RTF_IFSCOPE default]
  Public IPv4 via : utun4 (split-prefix 0/1)
  MagicDNS via    : utun4 (100.100.100.100)
  Active services : Tailscale

Checks
  [FAIL] 1. Physical enN Direct Egress & Sleep/Wake Exposure
         - Unprivileged probe bound to if!en0 reached 104.16.123.96:443 (203.0.113.x, 28ms) while egress tunnel was active
         - Sleep/wake networking flags active (powernap=1, tcpkeepalive=1, networkoversleep=1) may permit dark-wake traffic on en0
  [PASS] 2. IPv6 Egress Exposure
         - No global IPv6 (2000::/3) or physical IPv6 route observed on en0 right now (dual-stack networks may still expose IPv6 without a kernel PF inet6 drop rule)
  [FAIL] 3. mDNSResponder & DNS Resolver Bypass
         - Scoped resolver on en0 lists 192.168.1.1
         - IP_BOUND_IF(en0) UDP/53 query to 1.1.1.1:53 answered in 14ms
  [FAIL] 4. Tailscale Exit-Node & Tunnel Fallback Posture
         - FAIL-OPEN (inferred from snapshot): no verified kernel PF boundary blocks uid >= 501 on en0; exit drop or daemon restart may fall back to en0

Summary: 1 PASS · 3 FAIL · 0 WARN · 0 SKIP (exit 1)
Zero system configuration changes were made.
Permanent macOS kernel PF boundary: https://github.com/GitDimONE/vesper
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All checks `PASS` (or `SKIP` only) |
| `1` | One or more checks `FAIL` |
| `2` | No `FAIL`, one or more checks `WARN` |
| `64` | Invalid CLI usage |

## Read-Only & Privacy Contract

- **Zero configuration mutations:** Contains no firewall writes, route edits, `tailscale` state changes, `pmset`/`networksetup`/`scutil` writes, or disk writes. Child-process cleanup sends `SIGKILL` solely to timed-out read-only subprocesses spawned by `routevet`. Enforced by automated unit tests scanning `Sources/`.
- **Zero telemetry:** No analytics, crash reporting, update checks, or phone-home traffic.
- **Unprivileged by default:** Runs as your regular account (`uid >= 501`). When run with `sudo --inspect-pf`, active bypass probes and read-only Tailscale CLI queries explicitly drop to a validated `SUDO_UID`/`SUDO_GID` (or console owner `>= 501`), refusing elevated execution if no unprivileged UID exists.
- **Public IP masking by default:** A dedicated sanitizer masks public non-witness IPv4 addresses to `/24` (`a.b.c.x`) and public non-witness IPv6 to `/48` (`h1:h2:h3::x`) across structured topology fields, socket samples, and free-text findings before either JSON or terminal rendering. Review reports before sharing externally; pass `--show-ips` to unmask.
- **Transparent probe endpoints** (completely disabled with `--offline`):
  - `104.16.123.96:443` (`www.cloudflare.com/cdn-cgi/trace`) — IPv4 egress witness
  - `2606:4700::6810:7b60:443` (`www.cloudflare.com/cdn-cgi/trace`) — IPv6 egress witness (unscoped and `if!<enN>`)
  - `1.1.1.1:53` (UDP) & `1.1.1.1:853` (TCP port reachability; does not perform a TLS/DoT handshake) + discovered physical `enN` scoped IPv4 DNS (UDP/53)
  - `example.com` — query name used in minimal RFC 1035 UDP/53 wire probes
- **Honest verdict rule:** Timeouts and connection failures alone never prove a kernel PF block or `FAIL-CLOSED` state; `PASS` / `FAIL-CLOSED` requires affirmative read-only PF policy evidence (`sudo routevet --inspect-pf`). Socket `Δtxbytes` deltas record observed socket activity with a physical local address, not packet-level capture.
- **Passive Tailscale gate:** Only invokes read-only `Tailscale status --json` and `Tailscale debug prefs` when complete `scutil --nc list` and IPv4/IPv6 route inspection confirm the sole stock Tailscale route with zero competing tunnels.

## Tests

```sh
swift test
```

## Packaging & Standalone Release

`tools/routevet/` is self-contained for mirroring to a standalone public repository (`git subtree split --prefix=tools/routevet`) and Homebrew tap:

```sh
packaging/release.sh /tmp/routevet-dist
```

This builds `routevet` (`arm64`, clean temp scratch path), packages `routevet-<version>-macos-arm64.tar.gz` with `LICENSE` and `README.md`, emits a `.sha256` sidecar, validates the extracted binary's `--version`, `lipo -archs`, checksum, and `routevet.rb` syntax before publishing atomically to the output directory. `.github/workflows/ci.yml` provides the standalone macOS CI workflow once mirrored.

---

Built by [Vesper](https://github.com/GitDimONE/vesper) — a native macOS kernel PF boundary & egress verification utility. Licensed under the [MIT License](LICENSE).
