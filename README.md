# routevet

See which paths your Mac can use while a VPN or Tailscale exit node is active.
Routevet checks physical interfaces, IPv6 routes, DNS resolvers and tunnel
fallback. It runs in Terminal without installing a service or changing network
settings.

Routevet is a standalone project developed alongside Vesper. It requires no
Vesper installation or account. Its findings describe the current network.
They do not certify Vesper or any other VPN.

## Start with a local check

Routevet 0.1.1 is a source-only release. Build on macOS 13 or later with Swift 6. There are no third-party
package dependencies. The examples below use the binary in the checkout.

```sh
git clone --branch v0.1.1 --depth 1 https://github.com/GitDimONE/routevet.git
cd routevet
swift build -c release
.build/release/routevet --offline --quick
```

**Running without `--offline` sends network requests**, including requests
bound to a physical interface. A probe may expose your ordinary public IP to
the destination even when a tunnel is active. Use live mode only where that
traffic is acceptable.

| Command after `.build/release/routevet` | What it does |
| --- | --- |
| `--quick` | Run the live checks once |
| `--watch 60` | Observe for 60 seconds (default 30, range 0–300) |
| `--wake-test --wake-timeout 180` | Wait for sleep and wake, then sample for up to 15 seconds (timeout range 10–600) |
| `--offline --quick --json` | Print a local snapshot as JSON |
| `--no-color` | Disable terminal colors, also supported via `NO_COLOR` |
| `--help` or `--version` | Show options or version |

For optional packet filter (PF) evidence, review and build the source first.
Only run a trusted executable with administrator privileges.

```sh
sudo .build/release/routevet --offline --quick --inspect-pf
```

PF inspection reads rules. When elevated, Routevet runs active probes and
Tailscale queries as a validated unprivileged user or skips them if unavailable.

## Read the findings

Illustrative examples from different networks, paraphrased for clarity:

| Finding | Interpretation |
| --- | --- |
| PASS · No global IPv6 address or physical IPv6 route observed | The sampled interface has no observed IPv6 exposure right now. |
| WARN · Probe timed out, PF unavailable | The cause is unknown. A timeout alone cannot establish a block. |
| FAIL · A physical IPv4 probe reached its destination | A direct path worked. Review whether your policy permits it. |
| PASS · PF currently blocks outbound IPv4 on en0 | Evidence applies to that interface and address family. Tunnel loss was not tested. |
| SKIP · No exit node selected | There was no exit node to evaluate. |

A physical default route can coexist with a tunnel's split routes. Routevet
examines interface-scoped routes (`RTF_IFSCOPE`), interface-bound sockets
(`IP_BOUND_IF`), IPv6 and scoped DNS independently. Socket byte counters
indicate activity, not packet capture. Routevet never disconnects the tunnel
to simulate failure or forces the Mac to sleep.

JSON schema version 1 includes `checks` and `exitCode`. Exit 1 means at least
one FAIL, 2 means WARN without FAIL, 0 means only PASS or SKIP, and 64 means
invalid arguments. Check for skipped tests before relying on exit 0.

## Network activity and privacy

- Live HTTPS probes use `www.cloudflare.com/cdn-cgi/trace` at
  `104.16.123.96:443` and `[2606:4700::6810:7b60]:443`.
- DNS probes query `example.com` over UDP port 53 at `1.1.1.1` and discovered
  physical IPv4 resolvers. TCP port 853 on `1.1.1.1` checks reachability only.
- `--offline` disables active probes. Local system inspection can include
  read-only Tailscale status and preferences when route checks allow it.
  Other processes can still send traffic.
- Routevet sends no analytics or crash reports. Reports mask public IPs
  except known probe targets by default (IPv4 /24, IPv6 /48). `--show-ips`
  disables masking. Local addresses, process names, interface names and
  network details can still identify you. Review reports before sharing.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
