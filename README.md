# bestvpn.tunnels · v3.3 beta

Three TCP tunnel managers in one English menu. Run all three installers on the
**Iran entry server**, not the exit server. The exit needs SSH access from Iran
during installation and paired management, but does not need to download the
package from GitHub.

| Menu | Tunnel | Install on | Data-link initiator |
| --- | --- | --- | --- |
| 1 (red) | TCP Pilot 2.3-beta | Iran | Iran → exit |
| 2 (green) | TLSWrapper 4.1.1 Multi-link | Iran | Iran → exit |
| 3 (blue) | Atlax Multi-Link Reverse 0.2-beta | Iran | Exit → Iran |

Enable the relevant TCP inbounds in Xray on the exit first. The user-facing
port number must be identical on Iran and Xray. The separate inter-server port
is not part of the user profile. Configure firewalls explicitly; keep SSH
accessible from your administration network. Do not expose private keys.

## Installation

Linux with systemd, Python 3.10+, OpenSSH client on Iran and server on exit,
and OpenSSL. Run as root. The full offline package includes its tunnel binaries;
no apt or unzip installation is performed by the launcher. TLSWrapper retains
its existing platform requirements; Atlax includes Linux amd64 and arm64.

Online:
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main/install.sh)
```

Offline: transfer the offline ZIP to `/root/` on Iran with WinSCP (do not
extract it). Then run:
```bash
python3 -I /root/bestvpn.tunnels-v3.3-beta.zip
```

Add `verify` to that command to check bundled file checksums without
installing. The launcher installs/updates the menu, not the running services.
For subsequent management:
```bash
bestvpn.tunnels
```

* New Atlax pair: select 3, then 1, enter Iran and exit IPv4 addresses,
  the same TCP user ports (comma-separated or ranges), SSH port and reverse
  link TCP port (default 24685). Confirm. Enter SSH credentials only in the
  terminal after verifying the SSH host key.
* Existing recognized Atlax 0.1 installation: choose 3, then 5
  (`Upgrade / Auto capacity`). This keeps the addresses, user ports and
  certificates and updates both endpoints. **Run during a maintenance
  window. Both services restart and current connections close.** If the
  upgrade fails, inspect both services; restoration is best effort, and a
  partially upgraded pair may need the upgrade rerun. The new wire revision
  requires both endpoints to use the new binary.
* Atlax management: 1 status, 2 add ports, 3 remove ports, 4 restart,
  5 upgrade or recalculate capacity, 6 manual capacity, 7 start, 8 stop,
  9 recent local logs, 10 uninstall. Restart and reconfiguration interrupt
  active streams. Uninstall removes recognized Atlax services, executable,
  configuration and keys, keeps Xray and the other tunnels untouched, and
  leaves firewall rules/account for administrator review.
* TCP Pilot: select 1 for installation, upgrade or management. The bundled
  2.3-beta uses internal parallel workers on multi-core machines, automatic
  connection budgeting and up to five streams per TLS link. It is an
  experimental version; choose a lower stream width if necessary.
* TLSWrapper: select 2 for installation and management. Existing known
  single-link installations can switch to multi-link under option 9.
  Option 10 switches back to single-link. See the retained v3.2 documentation.

The management operation and data traffic are separate for Atlax:
Iran SSH → exit to deploy/manage; exit → Iran reverse mTLS links for data.
The exit agent can connect only to configured loopback Xray TCP ports.
Allow the reverse link port on Iran only from the actual exit IP, and
allow user-facing TCP ports on Iran for your clients. Provider firewalls
are not edited automatically. Host UFW, if active, receives scoped rules.

## Atlax capacity

Atlax Multi-Link Reverse is an experimental Go implementation derived from
Atlax, **not an official upstream release**. It uses authenticated TLS links
with independent stream flow control, distributes new streams across ready
links and replaces broken links. It requests BBR on the outer TCP sockets,
with system congestion-control fallback where unsupported. It does not
automatically change the global TCP congestion-control policy.

The automatic configuration uses the lower total/available RAM readings of
the two hosts at installation or capacity recalculation. Thresholds below
are in MiB. The listed ceilings are total simultaneous TCP streams across
all user ports, not a count of VPN users.

| Minimum total RAM | Minimum available RAM | Links × streams | Ceiling |
| ---: | ---: | ---: | ---: |
| 14,000 | 8,000 | 256 × 128 | 32,768 |
| 7,000 | 3,500 | 192 × 128 | 24,576 |
| 3,500 | 1,800 | 128 × 128 | 16,384 |
| 1,800 | 850 | 80 × 128 | 10,240 |
| 850 | 350 | 32 × 96 | 3,072 |
| smaller | 200 | 16 × 64 | 1,024 |

The installer chooses the highest eligible tier, or refuses below 200 MiB
available. Manual ceilings cannot exceed 32,768 streams. A runtime memory
headroom guard on each endpoint pauses new streams under memory pressure
and allows them again when headroom recovers. It does not evict existing
streams or guarantee that their memory usage cannot rise. Go's scheduler
uses available CPUs rather than assuming a fixed machine core count.
The configured number of links stays fixed until recalculation.

Local Linux amd64 test: 12,000 simultaneous echo connections across 128 links;
8 additional 2 MiB exchanges; removal of one link interrupted 94 streams,
while 11,906 continued and the pool recovered to 128. See ATLAX-TESTS.txt.
This is not a WAN/video throughput or Xray-production benchmark; it does not
establish that 32,768 streams can all carry heavy traffic. Existing broken
streams must reconnect. All links share the same underlying network path.
No tunnel can provide connectivity during a complete loss of that path.
ARM64 is cross-built but not runtime-tested. Test a real VPN profile and
peak-hour traffic before moving production users.

Status: compare active/peak, links_ready, capacity_ready, memory_paused,
memory_rejected, saturated, and link_errors over time. An increase in the
configured ceiling alone cannot fix CPU, bandwidth, packet loss or Xray
bottlenecks. Use the capacity tier appropriate for the weaker host.

## Source and build

Atlax derivative source, installer, test harness and upstream licensing
are included in `atlax-multi-source.tar.gz`. See its NOTICE and BUILD.md.
The upstream source commit is 24481c5d26cef241ed0d4d3cb1470b9f6756f2c5.
The new transport wire format is incompatible with the stock Atlax agent/relay.
