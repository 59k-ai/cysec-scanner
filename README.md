# cysec-scanner

A pure-Go, cross-platform, open-source network scanner engine that discovers the
network and reads service/OS and Windows/AD posture, emitting a structured
network-evidence payload consumed by a compatible collector. Published under the
Apache License 2.0 as the auditable engine behind a thin closed collector wrapper.

## MAC addresses on macOS

The engine reads MAC addresses (and from them the vendor) from the operating
system's neighbour (ARP) cache after the host sweep. On Linux that is
`/proc/net/arp`, on Windows `arp -a`; both are readable without extra rights.

A host that did not answer the ping is listed from that cache only if the
operating system has confirmed its entry (state "reachable"). The system keeps
the entry of a device that was switched off, and the ping makes it check that
entry, which takes some seconds. If such a check is still open after the sweep,
the run waits for it, up to 8 seconds; otherwise it does not wait. The state comes
from netlink on Linux and `GetIpNetTable2` on Windows, without extra rights and
without sending anything.

- An entry stays confirmed for up to about 45 seconds. A device that was switched
  off less than that before the run can still be listed.
- If the address of a device that is gone now belongs to another one that does not
  answer the ping either, that one can be missing from one run: the system first
  asks the old MAC.
- If the run is cancelled, hosts whose entry is still being checked are not listed.
- The sweep pings at most 65536 addresses. A host beyond that is listed only if its
  entry is confirmed anyway, as no ping makes the system check it.
- A static entry is never confirmed, so it lists no host that did not answer.
- Where the state cannot be read, which is always so on macOS, or the engine has no
  way to ping, every entry in the scope counts, and a device that is gone can be
  listed as long as it has one.

The scanning machine's own addresses are never in its own neighbour cache. For
a result that is one of the machine's own IPv4 addresses, the engine takes the
MAC from the interface that carries the address, read from the operating
system's interface list. This needs no extra rights and works on Linux, macOS
and Windows. Like a cache MAC, it sets the asset's `external_id` to
`mac:<mac>`, and `classification_evidence.evidence` records
`"mac_source": "local_interface"`. If the operating system reports a
placeholder instead of the real address (macOS can show `02:00:00:00:00:00`),
the address is ignored and the MAC stays `null`.

macOS 27 hides the IPv4 neighbour cache from processes that run without
administrator rights: `arp -an` prints nothing, and the routing sysctl returns
no neighbour entries (IPv6 neighbours and even the Mac's own interface show the
placeholder `02:00:00:00:00:00`). Local Network permission does not change
this. `--describe` then reports `"arp_cache": false`, and every
`mac_address` / `mac_vendor` stays `null`. The rest of the scan (hosts, ports,
names, OS guesses) is unaffected.

To get MAC addresses and vendors on macOS 27, run the command-line engine with
administrator rights:

```sh
sudo cysec-scanner --cidr 192.168.1.0/24 --payload-out scan.json
```

The engine stays read-only under `sudo`: it only reads the cache the kernel
already holds (in-process `sysctl`, falling back to `arp -an`) and opens no
socket that accepts connections.

That is true on every platform. The one socket that receives traffic nobody
asked for belongs to L2 discovery on Linux, which is off unless the
configuration explicitly turns it on. It is a packet socket that reads frames of
a fixed list of discovery protocols (such as ARP, DHCP, neighbour discovery,
mDNS and LLDP): broadcast and multicast frames, and also unicast frames of these
protocols that are addressed to this host. It has no port, does not use
promiscuous mode, and no frame is stored or logged.

Without administrator rights, two other sources still apply:

- **NetBIOS:** when a host has no cache entry, the engine uses the unit ID from
  the NetBIOS node-status reply it already requests for the host name (Windows
  hosts report their adapter MAC there; Samba usually reports zeros, which are
  ignored). It is used only for hosts on a local segment, it does not change the
  asset's `external_id`, and the asset's `classification_evidence.evidence`
  records `"mac_source": "netbios_self_reported"`, because the host reports the
  value about itself.
- **Entitled build:** an engine signed with Apple's restricted
  `com.apple.developer.networking.topology-observation` entitlement reads the
  cache in-process through `sysctl` `NET_RT_FLAGS_PRIV`. See the GUI README
  (untested). Hosts whose MAC is
randomized ("private Wi-Fi address", locally administered) have a MAC but no
vendor, because such addresses are not registered with the IEEE.

## L2 discovery (opt-in)

`--l2` (`scanner.Config.L2`) also inventories devices on the local network
segments that the scope does not cover: hosts in other address ranges, IPv6
hosts, and devices without an address.

```bash
sudo cysec-scanner --cidr 192.168.1.0/24 --l2 --payload-out scan.json
```

- On Linux it needs root or `CAP_NET_RAW`. Without it the scan runs as usual and
  the coverage says `unavailable` / `no_permission`.
- It listens for at least 120 seconds before the port scan (`--l2-listen`), and
  goes on until the end of the run. `--events=detailed` shows the time as the
  stage `l2`.
- It sends at most 10 ARP requests per second, over all interfaces, to the
  private ranges it sees and to those of `--l2-range`. The limit is only for
  these requests, not for the ordinary sweep. A range seen only in frames with a
  VLAN tag is not asked for. It also sends one ICMPv6 echo request to `ff02::1`
  on each interface, unless something is excluded.
- A host in another IPv4 range is recorded but never port-scanned, because its
  address may lead to another machine through the router. IPv6 hosts on the link
  are port-scanned, but one seen only with a public address is just recorded. The
  evidence has `port_scan_reason` where a port scan is missing, and `l2_only`
  where the host was never swept or port-scanned.
- `--exclude-mac` keeps a device out of the port scan and out of the results. It
  does not narrow the sweep; to keep an address from being swept, leave it out of
  `--cidr`. A device whose MAC becomes known only after the port scan was already
  scanned, and its events were already sent; its record is removed from the
  results. For a device with several ports, exclude every port MAC and address.
- Leaving an address out of `--cidr` is not an exclusion: a device heard over IPv6
  is still listed and port-scanned. Library consumers can exclude addresses
  (`L2Config.ExcludePrefixes`). With an excluded IPv4 address, a device heard
  without any IPv4 address is still listed, but not port-scanned
  (`port_scan_reason` is `foreign_range`): it may be the excluded one, and its
  IPv6 traffic does not show that. Excluding its MAC also removes it from the
  results.
- One run adds at most 4,096 assets and 16,384 further addresses from L2
  discovery, so that a device that invents others cannot make the result too large
  to send. Devices with an address in the scope or that answered a probe come
  first, then those seen first. Hosts found by the sweep are never dropped. If
  something was left out, the coverage says `partial` / `table_full`.
- The coverage of each interface is logged to stderr. Library consumers find it
  in `payload.Payload.ScanScope.L2`.

On Windows and macOS L2 discovery is reduced: one ICMPv6 echo request to
`ff02::1` for each interface that has an IPv4 address, and the neighbour table
of the system (`GetIpNetTable2`, `ndp -an`). It sends no ARP request and does not
listen for other traffic; its ICMPv6 socket keeps only the addresses that
replied. An old entry in the table does not prove that the device is still there,
and Windows can drop the replies to `ff02::1` before they reach the socket. So a neighbour with such
an entry that has not answered gets one echo request of its own, at its link-local
address: at most 256 in a run, at the rate of the ARP requests, and with hop
limit 1. It is listed only if it answers or the system confirms the entry; for an
entry that the system is still checking, the end of the run waits up to 8 seconds.
An excluded device is not asked, and neither is one that may be excluded: with an
excluded IPv4 address, a device whose IPv4 address is unknown; with an excluded
IPv6 range that is not link-local, every device. Such devices, those beyond
the 256 and those still waiting for their request when the run ends can be missing from the results. The event log has one line with their
number (`--events=detailed`), but the coverage does not show them. The coverage is reported as `partial` /
`platform_limited`, or as `partial` / `socket_error` if the ICMPv6 socket was
refused or failed, or the interfaces or the table could not be read at some point. On Windows that socket is a raw one, which some versions may
give only to administrators. The system also hands it other ICMPv6 messages, and
they are dropped unread beyond their type. macOS 27 hides the neighbour table from processes
without administrator rights, and the coverage is then `unavailable` /
`no_permission`.

## Scan scope

By default the engine refuses any scope outside private address space. The
accepted ranges are 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16 (RFC 1918),
100.64.0.0/10 (shared address space, CGNAT), 169.254.0.0/16 (link-local),
127.0.0.0/8 (loopback), fc00::/7 (IPv6 unique local), fe80::/10 (IPv6
link-local) and ::1. A range counts as private only if it lies wholly inside
one of them, so 10.0.0.0/7 is refused.

- The check also covers an auto-detected subnet: on a host with a public
  interface address, running without `--cidr` is refused.
- A list with even one non-private entry is refused as a whole: exit code 2,
  no payload written, and a `scope refused` line on stderr naming the entries.
- `--allow-public-scope` authorises non-private ranges. Use it only for address
  space you own or hold written authorisation to scan. Each use is logged to
  stderr as a structured `scope override used` line with the authorised scope,
  and the final `payload written` line carries `authorised_scope` and
  `scope_override_used`. Library consumers set `scanner.Config.AllowPublicScope`;
  `scanner.CheckScope` returns the same decision for logging before a run.
- The v8 evidence payload the CLI writes does not record the scope: v8 has no
  field for it. Keep the stderr log with the payload if you need a record of
  what was authorised. Library consumers get the decision on the returned
  value as `payload.Payload.ScanScope` (never marshalled into v8 output); payload
  schema v9 carries it as `scan_metadata.authorised_scope` and
  `scan_metadata.scope_override_used`.
- `authorised_scope` records what the guard authorised, not what was swept.
  Discovery probes IPv4 only, so an IPv6 entry such as fe80::/10 or fc00::/7
  can be authorised and recorded without being swept. Do not read the record
  as swept coverage.
- The scope is resolved once. Without `--cidr`, discovery sweeps the
  auto-detected prefixes the guard checked; an interface that comes up after
  the check is not swept.
- If the local interfaces cannot be listed, or none has a usable IPv4 network,
  auto-detect falls back to one /24 around the primary address. The detailed
  event stream then carries one warning, and library consumers see
  `AutoDetectFallback` on `scanner.ScopeDecision` and `payload.ScanScope`.
- Library consumers can replace built-in stages (`scanner.Config.Replace`), add
  assets (`ScanContext.AddAsset`) and hand over open ports another tool found
  (`ScanContext.RecordOpenPorts`); `ScanContext.PortTarget` says where a port
  stage may connect for an asset. The scope check runs first in every case,
  and the built-in port stage checks each address again before it connects. An
  asset it leaves out carries `port_scan: not_scanned` and a `port_scan_reason`
  in its classification evidence. If the port scan is interrupted, assets it did
  not finish carry `port_scan: partial` or `not_scanned` with reason `failed`.
- Consumers that find hosts with another tool can name them as discovery
  does (`ScanContext.LookupNames`): a PTR question to the system's resolver
  and, for IPv4, one mDNS question to the local multicast group and one
  NetBIOS node-status datagram to UDP port 137 of the host, at most half a
  second each. Only recorded assets with an address in the scope are asked,
  and the call writes nothing to them. A reply TTL the other tool measured is
  recorded with `ScanContext.RecordReplyTTL`, which gives the asset the same
  `os_ttl_family` evidence and hint as discovery's ping reply
  (`scanner.TTLFamily` is the mapping); call it before `RecordOpenPorts`, as
  the classifier reads the family when it classifies the ports. It sends
  nothing. `ScanContext.ReadHTTPBanners` repeats the built-in port stage's
  read on recorded plain-HTTP ports (80, 8080, 8008, 9000): one
  `HEAD / HTTP/1.0` request per port at the address `PortTarget` gives, within
  the polite timing limits. It records nothing; hand the texts to
  `RecordOpenPorts` as `OpenPort.Banner`, so a device that names itself on its
  web port is classified as after a built-in scan. No call here opens a
  listening socket.

## Downloads

Every release on the
[GitHub Releases page](https://github.com/59k-ai/cysec-scanner/releases)
carries these files (`<version>` is the tag, for example `v0.1.11`):

| File | What it is |
|---|---|
| `cysec-scanner-<version>-windows-x64.msi` | Windows installer (GUI + engine) |
| `cysec-scanner-<version>-windows-x64.zip` | Windows portable zip (GUI + engine) |
| `cysec-scanner-<version>-macos-universal.dmg` | macOS app, Apple silicon and Intel (GUI + engine) |
| `cysec-scanner-<version>-x86_64.AppImage` | Linux x86_64 app (GUI + engine) |
| `cysec-scanner-<version>-linux-{amd64,arm64}.tar.gz` | Engine only, Linux |
| `cysec-scanner-<version>-windows-{amd64,arm64}.tar.gz` | Engine only, Windows |
| `cysec-scanner-<version>-darwin-{amd64,arm64}.tar.gz` | Engine only, macOS |
| `SHA256SUMS` | SHA-256 of every file above |

Verify what you downloaded before you run it. In the download folder on Linux
(on macOS use `shasum -a 256 -c SHA256SUMS --ignore-missing`):

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Nothing is code-signed yet; a signed `SHA256SUMS` follows in a later release.

## Install on Windows

Download from the
[GitHub Releases page](https://github.com/59k-ai/cysec-scanner/releases). Each
release has a `SHA256SUMS` file. To verify a download, run
`Get-FileHash -Algorithm SHA256 <file>` in PowerShell and compare the hash with
that file's line in `SHA256SUMS`. Both downloads are x64 only.

**MSI (recommended):** `cysec-scanner-<version>-windows-x64.msi`. It needs
administrator rights, installs for all users to `C:\Program Files\Cysec Scanner`
and adds a "Cysec Scanner" entry to the Start Menu. To uninstall, use
Settings → Apps. The installer is not code-signed yet, so SmartScreen shows
"Windows protected your PC". Click **More info → Run anyway** to continue.
Installing a newer release upgrades the existing one in place. Installing an
older release over a newer one is refused.

For IT deployment (GPO, Intune), install and uninstall silently from an elevated
prompt:

```bat
msiexec /i cysec-scanner-<version>-windows-x64.msi /qn
msiexec /x cysec-scanner-<version>-windows-x64.msi /qn
```

**Portable zip:** `cysec-scanner-<version>-windows-x64.zip` needs no
administrator rights. Extract it anywhere and run `cysec-scanner-gui.exe`.
Keep `cysec-scanner.exe` in the same folder, because the GUI only looks for the
engine next to itself. The zip includes the Qt and Visual C++ runtimes, so
nothing else has to be installed.

## Install on macOS

Download `cysec-scanner-<version>-macos-universal.dmg` from the
[GitHub Releases page](https://github.com/59k-ai/cysec-scanner/releases) and
verify it with `shasum -a 256 -c SHA256SUMS --ignore-missing`. The app runs
natively on both Apple silicon and Intel Macs and needs macOS 13 or later.
Open the dmg and drag **Cysec Scanner** to **Applications**. The app includes
the scan engine (`Contents/MacOS/cysec-scanner`) and the Qt runtime, so nothing
else has to be installed.

The app is not signed with an Apple Developer ID or notarised yet, so macOS
blocks the first launch. Open it once, then go to System Settings → Privacy &
Security, find "Cysec Scanner was blocked" and click **Open Anyway**. When the
first scan starts, allow **Local Network** access; without it, macOS hides
every other host on the LAN. For MAC addresses, see
[MAC addresses on macOS](#mac-addresses-on-macos).

## Install on Linux

**AppImage:** `cysec-scanner-<version>-x86_64.AppImage` runs on x86_64 Linux
with glibc 2.36 or newer (Debian 12, Ubuntu 24.04, Fedora 37 and later) on
X11 or Wayland. It includes the scan engine and the Qt runtime, so nothing else
has to be installed:

```sh
chmod +x cysec-scanner-<version>-x86_64.AppImage
./cysec-scanner-<version>-x86_64.AppImage
```

If the system has no FUSE 2 (`libfuse2`), run it with
`APPIMAGE_EXTRACT_AND_RUN=1` set, or install `libfuse2` (`libfuse2t64` on
Ubuntu 24.04).

**Engine only:** each `cysec-scanner-<version>-<os>-<arch>.tar.gz` holds the
static command-line engine (no C library needed) with its licence files and a
short README. For example, on 64-bit Arm Linux:

```sh
tar -xzf cysec-scanner-<version>-linux-arm64.tar.gz
./cysec-scanner-<version>-linux-arm64/cysec-scanner --version
```

## License

Apache-2.0. See [`LICENSE`](./LICENSE). The Apache `NOTICE` obligation is
satisfied by [`NOTICE`](./NOTICE), which points to
[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).

## Data governance

Every embedded data file under `data/` is recorded in the single source of truth
[`data/allowlist.json`](./data/allowlist.json) with its SHA-256, license, and
provenance. A `go:embed` integrity test (`internal/governance`) two-way-matches
the embedded filesystem against that manifest, a layered denylist blocks
contaminating (copyleft/OEM) datasets, and `cmd/datacheck` runs both gates as a
CI contract (GitHub Actions, `.github/workflows/governance.yml`).

## Versioning convention

`cysec-scanner` versions via **git tags** and the `go.mod` module path; release
tooling derives build-time version info from the git tag / commit. There is no
in-tree version constant to bump.
