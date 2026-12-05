# FreeSense Optional Packages

## Build, repository and installation

`publish.list` names the origins that are delivered. `freesense-os-base/build/optional --work DIR` (Linux with KVM,
or the pinned FreeBSD host) builds them with the pinned ports tree against freshly built System packages and writes
`DIR/out/optional`: the packages, the third-party programs they run with that no System has, and the catalogue.
`--sign-key KEY --public-key PUB` signs it with the repository signing step. The System build reads nothing here.

An installed system finds the repository through a file in `/usr/local/etc/pkg/repos/` whose repository name starts
with `FreeSense` (a custom repository may not supply `FreeSense-pkg-*`). Nothing is published yet, so a test copies
`out/optional` to the appliance, copies the public key and writes `FreeSense-optional.conf`:

```
FreeSense-optional: {
	url: "file:///var/db/freesense/optional-repo",
	signature_type: "pubkey",
	pubkey: "/usr/local/etc/pkg/keys/freesense-optional.pub",
	enabled: yes
}
```

Install and remove under System > Package Manager. pkg ends every process a package's install scripts leave running,
so a package names its services in `share/FreeSense/package-services/<package>` and the Package Manager starts them
after the operation; after `pkg install` in a shell they start at the next boot or with `service NAME start`. Removal
in the Package Manager also removes the dependencies nothing else needs; settings stay in `config.xml`.

## BIND authoritative DNS

Open **Services → BIND DNS Server** to select internal IPv4 and IPv6
listeners, define client ACLs, order views and manage primary zones.
Save changes as a draft and apply the reviewed revision. The BIND
dashboard widget shows live service state and active listener and zone
counts when the caller has the package read grant.

The local package supports A, AAAA, CNAME, NS, MX and TXT records.
Startup replays the approved policy and reconciles the selected addresses.
See the [BIND parity tracker](../planning/bind.md) for the remaining workflows.

## Net-SNMP polling

Open **Services → SNMP (NET-SNMP)** to configure exact internal IPv4 and
IPv6 listeners, host metadata, SNMPv3 authPriv users, and source-scoped
read-only v2c communities. Save each draft section, then **Apply** to
activate the reviewed settings. The page distinguishes active listeners
from pending settings. Credential values are write-only.

The native launch helper `libexec/freesense-daemon-exec` comes from the FreeSense-native
package and needs no Lua runtime.

## ANDwatch address monitoring

Open **Services → ANDwatch** to select internal interfaces and configure
retention and capture filters. **Save** stages a draft and **Apply** makes it
active. The service restores the approved settings at startup.

**Status → ANDwatch Database** has its own read grant. Select an approved
interface to search current or historical IPv4 and IPv6 address records.
Disabling capture keeps the history accessible for selected interfaces.
Remote change notifications and scheduled vendor data refresh remain open.

## Softflowd flow export

Open **Services → softflowd** to choose assigned interfaces, order their
capture indices and enter a numeric IPv4 or IPv6 collector address.
Choose NetFlow v1, v5, v9, IPFIX or PSAMP, then **Save** and **Apply**.
The page displays draft and active indices. Startup restores the approved
settings. If a replacement fails, the service restores the prior exporters
when their approved interface bindings still match.

FreeBSD amd64 verified these workflows with signed softflowd 1.0.0_1.
The local support overlay includes the pinned 1.0.0_2 capture timeout patch.
Quiet-interface timing on that binary remains open.

## LLDP discovery

Open **Services ? LLDP** to see the local chassis and discovered neighbors.
The **Settings** tab selects directly assigned Ethernet interfaces, chassis
and management interfaces, receive-only mode, AgentX and protocol modes.
**Save** stages a revision. **Apply** activates that revision. Startup restores
the last applied settings. An unavailable approved link suspends discovery
until the link returns or an operator applies a different selection.

The pinned lldpd 1.0.22 support port assigns its privilege-separation directory to the declared `_lldpd` account. The FreeBSD amd64 wire tests used signed 1.0.21 with equivalent directory ownership supplied by the isolated lab. Package installation and wire tests on 1.0.22 remain open.

## VMware Guest Tools

Open **Status → VMware Guest Tools** to view the guest daemon state.
The Services status grant and the package read scope authorize inspection.
Package write access also enables Start, Stop and Restart when the observed
state permits them. The wrapper uses the FreeBSD nox11 dependency and
preserves an administrator's existing tools configuration.
Browser and native port metadata (local evidence)

Install through the Package Manager, the daemon and both kernel modules, reboot, guest shutdown and reboot
requested by VMware, and removal were verified on VMware Workstation 2026-11-28 (open-vm-tools 13.1.0). Removal
stops the daemon; loaded kernel modules stay until the next reboot. Pinned 1.2 had no page or settings, only the
"VMware Guest Daemon" service entry, which is kept.

## WireGuard

Open **VPN ? WireGuard** to configure the tunnel and peers. Use **Status ? WireGuard** for public runtime status. [Firewall rules, setup and protected recovery](../planning/wireguard.md)

## UDP Broadcast Relay

Under **Services → UDP Broadcast Relay**, manage separately supervised IPv4
broadcast services by UDP port and selected internal interfaces. Each instance
has a stable ID. Apply after reviewing the saved settings. [Setup, firewall requirements and packet checks](../planning/udp-broadcast-relay.md)

## mDNS Bridge

Open **Services → mDNS Bridge**. The `net/FreeSense-pkg-mDNS-Bridge` port provides the `/packages/mdns-bridge`
editor and the `freesense_mdns_bridge` rc service. It relays IPv4 or IPv6
service discovery across explicitly selected internal interfaces. Its global
inbound filter and the host's PF policy have separate controls. [Operator guide and amd64 verification](../planning/mdns-bridge.md)

## TFTP file management

**Services → TFTP Server** opens the listener settings. The package catalog
also exposes the separate **TFTP files** page to operators with file access.

`ftp/FreeSense-pkg-tftpd` adds the **TFTP files** page at `/services/tftp/files`. The previous `/packages/tftp` URL also opens it.
It lists eligible files in `/tftpboot` and accepts binary uploads or removes the file selected by the
operator after confirmation. The package installs its descriptor and provider
outside the public document root. The System management router authenticates
the request and applies the `page-services-tftpd` grant and the read or write
scope for `packages.tftp`. The removal API accepts a browser-origin-checked
JSON PUT to `/api/v1/packages/tftp/files/remove` containing a filename and
the revision returned by `GET /api/v1/packages/tftp`. Upload uses multipart PUT
to `/api/v1/packages/tftp/files/upload` with that revision and one to eight binary files under `file[]`.
The batch allows 64 MiB per file and in total, including empty files. The
provider validates all original basenames and rejects duplicates, then streams
every file into a private same-filesystem journal. After checking byte counts,
permissions and destination identities, it publishes each member under the
same directory lock. The next management request rolls an unfinished batch
back after interruption. A committed journal is cleaned without undoing the
upload. Unmanaged file readers may observe individual renames during publication. FreeBSD ownership is
`nobody:nobody` and the final mode is 0640.

This operation traces to `tftp_files.php` and `tftp_filesdir_bounds_check()`
at Optional Packages revision `7ac91ec4286f7a496a67e8fd9d122640a2464b16`.
The pinned code uses CSRF-checked POST and accepts regular files nested beneath
the TFTP root. The fresh package manages direct children with the pinned upload
filename grammar, up to 128 ASCII characters. It excludes symbolic and hard
links, subdirectories and hidden files. It takes a directory lock, checks the
revision and file identity, and requires a root-owned directory with no group
or other write permission. Concurrent package removals serialize. A change
to the visible list requires a refresh. Existing TFTP data stays in place.

**Back up files** saves one private local snapshot of managed files. **Restore
files** restores missing files and overwrites matching names after confirmation.
Files added afterwards stay in place. A read-only operator can see the backup
summary. Creation and restore use the existing page grant, write scope and
central AJAX validation. A replacement backup invalidates an earlier restore
request. The limit is 4,096 files, 64 MiB per file and 256 MiB per snapshot.

The snapshot is stored outside the TFTP root at
`/var/db/freesense-tftp-backup/files.sqlite`. The package leaves it in place
during removal. An interrupted restore is reconciled by the existing upload
journal. FreeBSD amd64 reproduced a killed backup writer and a killed restore
after its first rename, preserving the existing snapshot and recovering the
file batch. Individual downloads use the section below. Portable archive download is documented below. Browser and FreeBSD evidence (local evidence)

File management needs filesystem write permission on the trusted directory.
The PHP 8.6 CLI dependencies are `php86-dom` for the System command snapshot
and `php86-sqlite3` for file backup and restore. The port also depends on the System
provider interface and the exact 1.2 platform ABI. The PHP test exercises
the provider on temporary data. The FreeBSD ports metadata and staging test
checked the installed paths and mode-0644 descriptor and provider.

A native interoperability test published a 1,800-byte binary with this
provider and retrieved it in four TFTP blocks using the stock FreeBSD
client. The signed `tftp-hpa` 5.2_3 daemon ran on an isolated loopback
interface with a read-only filename map. An attempted overwrite received
an access-denied reply and the file's bytes remained intact. Repeat with
`sh tests/lab/tftp-download.sh --download-lab /path/to/verified/in.tftpd`
from the Optional Packages component. Native transfer (local evidence)

### Individual file downloads

Select **Download** on a TFTP file row. The TFTP page grant and
`packages.tftp:read` authorize the authenticated file request. FreeSense
streams up to 64 MiB from the verified file and checks the received length.
Empty files are supported. PHP and Chromium evidence (local evidence)

**Download archive** streams the current managed files as `tftp.bak.tgz`
with the same read access. Creating or restoring the private backup continues
to require write access. Chromium and FreeBSD archive evidence (local evidence)

## TFTP listener

The **TFTP listener** page at `/packages/tftp-settings` configures one locally present IPv4 or IPv6 address on UDP port 69. Fresh settings are disabled. The defaults are loopback `127.0.0.1`, a maximum transfer block size of 512 bytes and request logging off. The inherited block-size range is 512 through 65464 bytes. Saving validates the settings and their revision. **Apply saved listener settings** or the `freesense_tftp` rc service reconciles the local daemon. An operator can disable a listener after its address disappears.

The package runs `ftp/tftp-hpa` against `/tftpboot` with a fixed read-only filename map. Uploads go through the authenticated file-management page. The master listens only on the selected address and transfers under the `nobody` account. Its private process record, executable, arguments and socket owners are checked before acknowledging activation. An unchanged reapply keeps the running PID. A failed settings change attempts to restore the previously confirmed listener. The CLI provides `freesense-tftp apply`, `status` and `stop`; stopping also works if the saved XML is unreadable.

The settings trace to `ftp/FreeSense-pkg-tftpd/files/usr/local/pkg/tftpd.xml` and `tftpd.inc` at Optional Packages revision `7ac91ec4286f7a496a67e8fd9d122640a2464b16`. The FreeBSD VNET test sends real requests to the signed daemon using the packaged CLI and rc entry points. Run `sh tests/lab/tftp-listener.sh --vnet-lab /path/to/verified/in.tftpd` from the Optional component. It needs the adjacent System source. IPv4 and IPv6 transfers, logging and rollback (local evidence)

The stock FreeBSD 16.0-CURRENT `tftp` client in this lab stopped after the first 1468 bytes when it requested 4096 and the server acknowledged 1468. With that client, leave its default 512-byte setting or request a block size within the configured server maximum. An independent RFC 2348 client requested 4096, accepted the capped block size and retrieved all 3220 bytes over both address families. Stock client trace (local evidence) Complete capped transfers (local evidence)

## Prometheus node exporter

The **Prometheus node exporter** page at `/packages/node-exporter` manages the
Optional package `sysutils/FreeSense-pkg-node_exporter`. It starts disabled.
The page configures a loopback IPv4 listener, a port from 1024 through 65535
(default 9100), and one to five FreeBSD collectors. The choices are
`boottime`, `cpu`, `loadavg`, `meminfo` and `time`. The initial selection is
`cpu` and `time`. Prometheus can scrape the running exporter at
`http://127.0.0.1:9100/metrics` when using the default port.

GET `/api/v1/packages/node-exporter` returns the settings and their revision.
The shared router checks the `page-services-node-exporter` grant and
`packages.node-exporter` read or write scope. **Save settings** submits a JSON
PUT to `/api/v1/packages/node-exporter/settings`. Authorization, revision
comparison and the XML edit occur under a single System configuration lock.
A repeated save preserves the exact primary and recovery history. **Apply saved
settings** submits the revision to `/api/v1/packages/node-exporter/apply`.
Applying requires local FreeBSD administrative access. The service checks
the unprivileged process, its arguments and bound socket. On a port conflict
it restores the previously confirmed listener for the current boot.

The package declares `php86`, `php86-dom`, the 1.2 platform ABI, the System
provider interface and `sysutils/node_exporter`. Its rc service is
`freesense_node_exporter`; administrators can also run `freesense-node-exporter
apply|stop|status`. Package removal stops the managed process. Installation
and boot reconcile the saved enable setting. The port supplies no binary
exporter of its own.

The reference at `7ac91ec4286f7a496a67e8fd9d122640a2464b16` uses
`pkg_edit.php?xml=node_exporter.xml`, the generic `page-package-edit` grant
and the callbacks `node_exporter_validate_form`, `node_exporter_write_config`
and `node_exporter_sync_config`. The fresh package assigns a package-specific
grant. Additional interfaces, textfile scripts, cron, extra flags and broader
collector coverage remain pending. The local port framework resolved the
PHP module and native binary dependency. The isolated FreeBSD VNET test
scraped the signed catalogue's 1.11.0_10 binary on final PHP 8.6.0. The
Development support-port reference tracks 1.12.1.

## QEMU Guest Agent

`emulators/FreeSense-pkg-Qemu-Guest-Agent` integrates the FreeBSD `emulators/qemu@guestagent` package on a standard FreeSense 1.2 installation. It requires the exact `FreeSense-platform-abi=1.2.0` System package. Select this compatibility contract explicitly with `FREESENSE_PACKAGE_TRAIN=2.0` when evaluating the port. Place both the origin and `Mk/bsd.freesense-package.mk` in the ports overlay.

Configure the hypervisor to expose a virtio serial port named `org.qemu.guest_agent.0`. Installation checks the resulting character device at `/dev/vtcon/org.qemu.guest_agent.0`. The upstream service starts when the channel is available. If the VM initially has no channel, configure it and then reboot or run `service qemu-guest-agent start`. Use `service qemu-guest-agent status` to inspect the daemon. Setting `qemu_guest_agent_enable=NO` in `/etc/rc.conf` overrides the package default. The package starts no TCP listener.

The package owns `etc/rc.conf.d/qemu_guest_agent/50-freesense.conf` under the ports prefix. FreeBSD sources this fragment at service startup. Removal drops the fragment and stops a running instance unless the administrator has independently enabled the upstream service. Staging at an alternate root leaves live services alone. Cloud images install this package like any other system, so nothing refuses it there.

### QEMU reference and acceptance

The Optional Packages reference is `7ac91ec4286f7a496a67e8fd9d122640a2464b16`. The original guest-agent hooks call the global PHP package dispatcher, write an rc setting and maintain a second rc script name. The fresh implementation uses native package phases, the upstream rc script and one package-owned configuration fragment. It keeps standalone service operation; cloud images and installed systems use the same package. The FreeBSD ports reference `68edce2ee778a82cc41138f080f66bc5b43cfbcc` supplies the upstream guest-agent flavor and its `qemu_guest_agent` rc variable.

Run `python -B -m unittest discover -s tests` here or `python tools/check.py --component freesense-packages` from the refactor workspace. The local lifecycle test exercises the hook templates with a disposable rc service. It covers missing dependencies, alternate roots, absent or invalid channels, administrator settings, start failures, repeated installs and removal.

A disposable FreeBSD 16 amd64 VM installed `qemu-guest-agent-11.1.3_1` and its 11 dependencies from the verified FreeBSD catalogue. The wrapper hooks started the native service, preserved its PID on repeat installation, stopped it on removal and respected independent administrator settings. The host received two successful `guest-ping` responses over `org.qemu.guest_agent.0`. A transaction with a signed FreeSense wrapper archive and arm64 protocol coverage remain open. Native test, catalogue and transcript (local evidence)

Native FreeBSD 16 ports evaluation resolved `qemu-guest-agent>=0:emulators/qemu@guestagent` and the exact `FreeSense-platform-abi=1.2.0` dependency, selected all three package hooks and refused an unset train. Native `apply-slist` and `do-install` staged the rc configuration fragment. The pinned and refactored System ABI providers produced identical train marker contents.

## AdGuard Home binary

`www/adguardhome-bin` supplies `${PREFIX}/bin/AdGuardHome` for FreeBSD amd64 and aarch64. The executable comes from AdGuardTeam's GPLv3 release v0.107.79. The port declares the bundled license and a conflict with `adguardhome`, which owns the same executable. The upstream artifact can be identified with `AdGuardHome --version` after installation. DNS configuration and service startup belong to the consuming integration or the administrator.

The Development reference at `7ac91ec4286f7a496a67e8fd9d122640a2464b16` includes the support port and its consumer in `security/FreeSense-pkg-ThreatShield/Makefile`. The support port has no dependency on FreeSense internals. The revised recipe keeps each upstream archive under a versioned distfile directory, verifies the executable's FreeBSD ELF class and machine type, and preserves its bytes during staging. ThreatShield integration remains pending.

FreeBSD 16 evaluated both architecture selectors against ports revision `68edce2ee778a82cc41138f080f66bc5b43cfbcc`. The native ports checksum target verified the official archives against the Development digests. Both contained the GPLv3 text and a statically linked FreeBSD executable. Native `do-install` produced a single mode-0555 executable for each selector. The pinned recipe's install step altered both executable hashes. The revised outputs matched the unmodified release executables byte for byte, and swapped binaries failed before changing the staged file. The aarch64 selector was exercised on the amd64 staging host. Runtime DNS service and binary package installation were outside this staging check.

## CrowdSec

`security/FreeSense-pkg-CrowdSec` runs the CrowdSec engine and blocks the addresses of its active decisions in the packet filter. **Services > CrowdSec** enables the engine (the 1.2 element `installedpackages/crowdsec/enable`), optionally includes the community blocklist, shows engine, decision count, metrics and the last firewall and table results, and enrolls the engine in the CrowdSec console (the token is write-only and passed once to `cscli`). **Status > CrowdSec Decisions** lists and removes decisions; the Alerts and Collections tabs list alerts, collections, parsers and scenarios, and install or remove collections.

Enforcement uses the package firewall hook ([contract](../planning/package-pf-hook.md)): the registration declares the table `decisions` and an inbound block of it. Saving the page stores the choice with the settings and starts `freesense-crowdsec firewall` in the background, which loads the hook into the confirmed policy and fills the table; cron refreshes the table every minute through `freesense-pf-table crowdsec decisions replace`. The table is kept while CrowdSec is stopped. Test: `tests/CrowdSecTest.php`. Native verification (engine start on FreeBSD 16, hook load, packet test) is open.
