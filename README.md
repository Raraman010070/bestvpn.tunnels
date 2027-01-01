# bestvpn.tunnels · v4.10.4 beta

### Connection-capacity audit

Options 10–14 (OpenVPN TAP, SSTP, OpenVPN TUN, Realm TLS and Steady-Tun) no longer generate a fixed HAProxy maxconn. HAProxy 2.8 determines its limit from the available descriptor budget (and its SSL/memory constraints). New proxy services request 262144 file descriptors. Reverse engines (Molehill, FRP, Chisel, GOST), XHTTP, Orbien and NPS also receive the larger descriptor budget; their generated configurations do not set a fixed total user connection cap. FOU has no user-space proxy admission limit.

TCP Pilot no longer enforces an absolute 8192-session ceiling: the automatic budget uses the available CPU and RAM, and manual mode permits values above 8192. Its live CPU/RAM protection remains. The entry worker pool relies on the parent admission budget. TLSWrapper and Atlax retain their bounded multi-link/stream designs and resource guards; those are not HAProxy limits and cannot be removed by editing maxconn. Link-pool sizes are not the same as user connection counts. The operating system, upstream engines, RAM, CPU, bandwidth and peer capacity still determine real throughput.

Updating the installer preserves existing service configurations. New settings apply to new installations; an existing TCP Pilot pair may use Upgrade during maintenance. Existing HAProxy pairs require a controlled configuration migration and service restart; active sessions close. No production capacity has been benchmarked by this change.


### Option 5 · Molehill Multi-Port

Setup reports pending TCP ports for up to 120 seconds. If no user port is registered after 55 seconds while the control listener is up, setup retries the new exit service once. Partial registration does not trigger a restart. Verify each client after setup.
Choose 5 then 1 on Iran. Enter 1–64 unique TCP ports from 1024 through 65535, for example 29630,17490. Each maps to the same loopback port on the exit. Reserve a separate control port (default 45171). The data pool setting stays at 8. Existing single-port pairs keep their configuration. To change the list, remove the managed Molehill pair and install it again during a maintenance window.

### NAT and direct IPv4
The menu proposes the routed public IPv4 when assigned locally. For private or shared IPv4 routes it tries HTTPS via curl on that source (icanhazip.com, api.ipify.org, checkip.amazonaws.com). Those services see the outbound IP. Enter accepts the suggestion. Override with the actual public address if necessary. New installs use the local source towards the exit for listening and retain the public IP for peer access. Use a stable 1:1 NAT mapping. Ensure inbound user ports, and the link port on reverse tunnels, reach the machine at the same port numbers. FOU requires UDP forwarding. No inbound mapping can be inferred from outbound HTTPS. Asymmetric NAT, dynamic leases, multiple gateways and provider filtering may require provider setup. Existing services keep their original configuration.

Option 17 NPS Enhanced (China) is a reverse TCP tunnel over TLS. On Ubuntu 24.04 amd64 run the ZIP on Iran, select 17 then 1 and enter 1–128 unique ports such as 41680,42760. Each port forwards to the same TCP port on exit loopback. SSH is needed for setup. Only the exit IP can reach the Iran link (default 27467). Web, P2P and UDP listeners are disabled. Test your profiles after setup. Remove on Iran first and optionally remove on exit. The standalone exit manager handles script-installed pairs only. GPLv3 license in nps-LICENSE. Unmodified linux amd64 release binaries and corresponding source at https://github.com/djylb/nps/releases/tag/v0.35.8 and https://github.com/djylb/nps/tree/v0.35.8 .

Option 16 Orbien (China) uses reverse TCP, token and mTLS with 16 shared ready connections and no TCP mux. The China label is a menu category. Run on Ubuntu 24.04 amd64 in Iran. Enter 1 to 128 distinct TCP ports and allow the exit address on the Iran TCP link (27465 by default). SSH and local services on exit loopback are required. Reinstall before certificate expiry (730 days). The server was built for generic x86-64 from https://github.com/orbien-org/orbien/tree/v3.11.0 without dashboard assets, bundled with the official musl client. See orbien-LICENSE.

Option 15 uses XHTTP + REALITY over TCP with automatic connections. One link port (default 27464) carries up to 128 distinct TCP user ports. Run the ZIP on Ubuntu 24.04 amd64 in Iran using the routed IPv4. Requires Python 3, OpenSSL, systemd, SSH, iproute2 and iptables. Each port must listen on exit loopback. Installation checks listeners and TCP reachability only. Verify each client profile. Manual services are never overwritten. Remove locally first, then optionally over SSH. The embedded Xray 26.4.25 is unmodified. MPL 2.0 license in xhttp-LICENSE and source at https://github.com/XTLS/Xray-core/tree/v26.4.25 . Reinstall before local certificate expiry (730 days).

Option 14 runs Steady-Tun 1.5.0 with HAProxy and mutual TLS. Run the offline ZIP on Ubuntu 24.04 amd64 in Iran. Python 3, OpenSSL, SSH, systemd, iproute2, dpkg-deb and iptables are required. The exit receives the bundled HAProxy packages via SSH. Use the routed Iran IPv4. Enter 1 to 128 distinct TCP user ports with matching Xray listeners on the exit loopback. Reserve one consecutive exit TCP port per user port starting at 27463. Each port keeps 16 idle sessions, renewed after 90 seconds. HAProxy derives capacity from its file-descriptor budget; there is no fixed installer connection cap. Idle sessions also consume resources. Certificates expire after 730 days. Reinstall before expiry. Removal is local first. For manually installed services use their original management method. See steady-LICENSE for the upstream license.

Option 13 is Realm TLS, TCP only, for Ubuntu 24.04 amd64. Iran uses bundled HAProxy. Exit requires curl, GitHub access for the pinned Realm 2.9.6 archive, OpenSSL and iptables. Allow one consecutive exit TCP port per user port starting at 27462 from the Iran address. Xray must listen on each matching exit loopback port. The entry uses one TLS connection per incoming TCP connection, with HAProxy automatic capacity. Renew by reinstalling before the certificate expires in 730 days. Existing manual services are not adopted. Removal starts on Iran and optionally continues on the exit.

SSTP option 11 now transfers paired libraries and simulates installation using local packages only. The exit still needs Internet access for building and downloading. Existing tunnels do not need reinstallation.

New successful menu installs also deploy bestvpn.exit via a separate SSH call. A failed transfer leaves the tunnel running. For existing pairs run the standalone Exit ZIP on the exit.

Telegram ID : [https://t.me/raman_cv](https://t.me/raman_cv)

After a successful installation, all sixteen tunnel options return directly to the main
menu with a confirmation message. No extra Enter or Back is required.

The main menu refreshes the active tunnel and exit IPv4 on each redraw.
It checks locally managed systemd services and their established TCP links.
No SSH login is required for this view. This is a socket snapshot, not an
end-to-end application test. Removing the last pair clears the displayed peer.

Ten TCP tunnel managers and one FOU/IPIP option. Run all sixteen installers on the
**Iran entry server**, not the exit server. The exit needs SSH access from Iran
during installation and paired management, with a verified host key.

| Menu | Tunnel | Install on | Data-link initiator |
| --- | --- | --- | --- |
| 1 | Personal FOU + IPIP (UDP) | Iran | Both |
| 2 (red) | TCP Pilot 2.3-beta | Iran | Iran → exit |
| 3 (green) | TLSWrapper 4.1.1 Multi-link | Iran | Iran → exit |
| 4 (blue) | Atlax Multi-Link Reverse 0.2-beta | Iran | Exit → Iran |

Enable the relevant TCP inbounds in Xray on the exit first. The user-facing
port number must be identical on Iran and Xray. The separate inter-server port
is not part of the user profile. Configure firewalls explicitly; keep SSH
accessible from your administration network. Do not expose private keys.

The main menu suggests the entry IPv4 using local Linux routing and interface data.
Press Enter to accept the bracketed address on new installs, or type another IPv4.
If the public address is ambiguous or behind NAT, enter it manually. Existing
pairs keep their saved addresses. The installer reports port conflicts before SSH.

The entry TCP check uses SO_REUSEADDR for reusable closing connections.
An active listener still blocks installation. If the kernel still rejects
the bind, the check shows local socket states before any SSH attempt.

## Option 9 — toggle ping

Select 9 to toggle local IPv4 ICMP echo replies. The label switches between
“closing ping” and “enable ping”. Select 9 again to reverse the change. There is no extra Enter prompt between choices.
The menu shows the current reply status. This can affect ping-based monitoring.
It does not change IPv6, the exit host, or persistent configuration. Restore
IPv4 replies with `sysctl -w net.ipv4.icmp_echo_ignore_all=0`.

## Options 5–8

| Menu | Engine | Transport | Default link TCP |
| --- | --- | --- | --- |
| 5 | Molehill 1.0.0 Multi-Port | Noise control, TCP pool of 8 | 45171 |
| 6 | FRP 0.72.1 | TCP + TLS, token | 7000 |
| 7 | Chisel 1.13.1 | SSH over WebSocket, pinned fingerprint | 7000 |
| 8 | GOST 3.3.3 | 64 reverse TCP links, authenticated Relay + TLS | 7001 |

Run on Iran. The exit initiates all four links. Requires **Linux amd64**, root,
systemd, useradd, OpenSSL, Python 3.10+ and ssh on the entry, SSH root access
to a trusted exit with Python 3.10+ and systemd. The manager uses the exit as
a trusted software source when local archives are absent. Verify its SSH host
key before entering credentials. SSH may prompt more than once.
Each engine manages one pair. Options 6–7 take one public TCP port (1024–65535). Select a free
link port for each pair. Restrict link ingress to the exit IP, especially for
GOST whose authenticated relay allows binding. Open the public TCP port for
users and limit public access to the exit inbound separately.

Choose 5–8, then 1. Enter both IPv4 addresses, the Xray TCP port, a link
port, and the SSH port. Confirm with INSTALL. The exit must already accept
TCP on 127.0.0.1 at the requested user port. Test the actual Xray profile
against the entry IP. A listening port alone does not prove end-to-end traffic.
Choices 2–7 show status, restart, stop, start, show logs or remove the pair.
Removal requires REMOVE. Locked system accounts and state directories remain for administrator review. Stop is temporary until reboot. No firewall, BBR or Xray changes.
Existing manually installed services are not imported or replaced. If a link
fails, inspect both logs and check the two firewall rules. A failed exit install
may leave the entry ready for inspection. Use Remove pair before reinstall.
TLS certificates for FRP and GOST last 825 days. Reinstall before expiry.

### Local-first uninstall

In the launcher, confirm full removal with REMOVE. The entry is removed first.
Press Enter to skip the exit or y to request SSH cleanup of the matching exit.
This also works after an exit rebuild. Skipping SSH leaves any surviving exit
service running. Save its address first if you intend to clean it up later.
No automatic fallback to an unverified SSH host key is used.

### GOST 64-link mode

Option 8 accepts one port or up to 64 distinct comma-separated TCP ports
(1024–65535), e.g. `41680,42760`. Ranges are unsupported. Each entry port
maps to the same port on exit loopback. Start every matching inbound first.
The installer divides 64 reverse TLS links evenly among ports, with any
remainder assigned in input order. Two ports get 32 links each. Each port
uses round robin within its own group. Each connection stays on one link. The exit connects to the
same entry link port for all 64 links. The entry selects 64 unused loopback
ports from 31001–32000, skipping the user and link ports. Keep these private.
No extra firewall openings or separate load balancer are required.

Status shows how many loopback listeners the entry engine owns. Installation
waits for all 64 and all public listeners. Test with your Xray profile as well.
Updating the menu preserves existing pairs. To migrate, record
the addresses and ports, schedule downtime, remove the old pair with option
8 → 7 and install with 8 → 1. This regenerates credentials and certificates.

### 10 · OpenVPN TAP multi-port (Ubuntu 24.04 amd64)

Option 9 remains the local ping toggle. For 10, run 1 on Iran and enter a
comma-separated list such as `41680,42760,59893`. Each port uses the same eight
TCP links and forwards to the identical exit port. More than eight ports work.
HAProxy runs independent round-robin health checks per port and link.
Use Xray listeners reachable on the exit IPv4 and TAP addresses, not loopback
alone. Protect the public exit inbounds with your provider firewall.
Allow TCP 27001–27008 (or eight consecutive selected ports) from Iran at the
exit. Reserve 10.96.51.0/30 through 10.96.58.0/30. Both hosts need TUN/TAP,
systemd, iproute2, dpkg-deb, OpenSSL and BBR support. Exit needs iptables.
Verify SSH host keys at installation. Each endpoint generates its own key.
Peer certificates are pinned for 825 days. Reinstall before expiry.
AES-256-GCM only. No private keys are packaged.

The full ZIP includes SHA256-pinned Ubuntu Noble OpenVPN and HAProxy packages
and supporting libraries, extracted privately without system package changes.
For an online install the entry downloads missing packages from Ubuntu.
Option 2 checks every port. Use 7 to remove a managed pair before changing
ports. Removing the pair leaves the current kernel BBR setting in place.
Standalone trial units are not overwritten. Check system logs with 6.

### 1 · Personal FOU / IPIP

Adapted from [personal-fou-tunnel](https://github.com/Raraman010070/personal-fou-tunnel).
Run on Iran. This paired version manages one FOU interface per host, independent
of legacy pft-manager installs. Enter comma-separated TCP user ports.
The outer transport **requires UDP** (default 5555). Restrict it to the other
endpoint at the provider firewall. FOU has no built-in encryption or peer
authentication. Use encrypted applications over a trusted path.
Both hosts need Linux fou/ipip, modprobe, iproute2, iptables and systemd.
Use IPs assigned directly to each server. Exit TCP services must listen on
the exit and tunnel IPv4 addresses. The default private subnet is 10.80.0.0/30,
MTU 1400. Use a free UDP port and non-overlapping subnet. The entry enables
IPv4 forwarding and applies scoped DNAT/SNAT and TCP MSS clamping.
Removal deletes owned rules and interfaces, leaving host-wide forwarding
unchanged for other services. An active interface alone does not verify
reachability. Use Status to probe the exit ports.

### 11 · SSTP Multi-Link (Ubuntu 24.04 amd64)

Select 11 then 1 on Iran. Enter one or more matching Xray TCP ports separated
by commas. Xray must listen on all required exit addresses. Permit TCP
27441–27448 (or the chosen eight consecutive ports) from Iran at the exit.
Reserve 10.97.1.1/2 through 10.97.8.1/2 for PPP. Both hosts need /dev/ppp.
The exit requires Internet access even with the manager ZIP. It installs build
dependencies via APT, builds pinned accel-ppp 1.15.0 and sends Ubuntu client
packages over SSH. Iran needs a working dpkg/apt base but no Internet download.
The self-signed exit certificate is trusted via the verified SSH session.
Eight TLS connections carry PPP. HAProxy derives capacity from its file-descriptor
budget across all ports and checks each backend. This is not a capacity test.
Monitor RAM and throughput before increasing traffic. Inspect the certificate
before its five-year expiry and reinstall the pair for renewal.
Existing standalone test units are never adopted or overwritten. Removal
deletes managed SSTP files locally first and prompts for matching exit cleanup.
System packages remain installed. BBR settings are preserved.

New TAP and TUN clients bind outbound TCP to the selected Iran IPv4 with ephemeral source ports. SSH uses normal routing. The selected IP must be routable and visible to the exit without source NAT. Existing pairs retain their configuration.

### 12 · OpenVPN TUN Multi-Link (Ubuntu 24.04 amd64)

Run on Iran and select 12 then 1. Enter the exit IPv4 and matching TCP user
ports such as `41680,42760`. Permit the sixteen consecutive TCP ports on the
exit from the Iran address only (default 27541–27556). Each server needs
/dev/net/tun and the prerequisites listed for option 10. The full ZIP carries
the same verified OpenVPN and HAProxy packages as TAP. Only Iran needs the ZIP.
SSH transfers the exit files and each host creates its own private key.

The sixteen layer-3 point-to-point links use 10.98.1.1/2 through 10.98.16.1/2,
MTU 1400, TCP, pinned peer certificates (825 days), and AES-256-GCM.
Reserve these address pairs and make Xray reachable at all exit tunnel
addresses. Restrict direct public access to Xray separately. HAProxy uses automatic capacity
across all user ports. This is not a load test.
BBR is enabled on both endpoints. Use Status to check every port through
all sixteen paths. Remove deletes Iran first, then offers optional exit cleanup.
Updating the menu does not adopt or overwrite existing standalone trial units.

Existing eight-link pairs keep their saved layout. To migrate, record your ports, remove both sides during downtime and install again.

### ZIP variants

* The manager ZIP includes the original three bundles. Options 5–8 fetch their
  selected release once per install on the exit using official release digests.
  No GitHub access is needed from Iran. Launch with the actual manager ZIP name.
* For options 1–10 and 12 without downloads on either server, run
  `python3 -I bestvpn.tunnels-v4.10.4-manager.zip build` on a connected Linux host
  or run `python3 -I build-offline.py` from this checkout. Transfer the resulting
  `bestvpn.tunnels-v4.10.4-offline.zip` to Iran. Check its SHA256 over a trusted channel.
  The Offline package workflow also builds this ZIP and runs loopback tests.
  Download and unpack the outer GitHub artifact once to get the executable ZIP.
* Upstream archives are kept intact: [Molehill](https://github.com/NIyueeE/molehill),
  [FRP](https://github.com/fatedier/frp), [Chisel](https://github.com/jpillora/chisel),
  [GOST](https://github.com/go-gost/gost). See upstream tags for licenses and source.
  Run `python3 test_reverse.py` with Python 3.11+ to check configuration generation.
  Use `--live` only in an isolated Linux test environment with the full ZIP built.

## Installation

Linux with systemd, Python 3.10+, OpenSSH client on Iran and server on exit,
and OpenSSL. Run as root. The ZIP includes binaries for options 1–10 and 12 where needed;
no apt or unzip installation is performed by the launcher. TLSWrapper retains
its existing platform requirements; Atlax includes Linux amd64 and arm64.

Online:
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main/install.sh)
```

Offline: transfer the offline ZIP to `/root/` on Iran with WinSCP (do not
extract it). Then run:
```bash
python3 -I /root/bestvpn.tunnels-v4.10.4-offline.zip
```

Add `verify` to that command to check bundled file checksums without
installing. The launcher installs/updates the menu, not the running services.
For subsequent management:
```bash
bestvpn.tunnels
```

* New Atlax pair: select 4, then 1, enter Iran and exit IPv4 addresses,
  the same TCP user ports (comma-separated or ranges), SSH port and reverse
  link TCP port (default 24685). Confirm. Enter SSH credentials only in the
  terminal after verifying the SSH host key.
* Existing recognized Atlax 0.1 installation: choose 4, then 5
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
* TCP Pilot: select 2 for installation, upgrade or management. The bundled
  2.3-beta uses internal parallel workers on multi-core machines, automatic
  connection budgeting and up to five streams per TLS link. It is an
  experimental version; choose a lower stream width if necessary.
* TLSWrapper: select 3 for installation and management. Existing known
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
