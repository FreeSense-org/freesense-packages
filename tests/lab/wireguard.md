# WireGuard packet acceptance

Run this from the Optional Packages checkout in the designated disposable FreeBSD amd64 lab. The native kernel must support VNET, PF, nullfs and WireGuard. The scripts use the installed PHP 8.6 CLI, stock `wg`, and the fresh System source tree. They load the base WireGuard module if needed and unload it at the end if they loaded it. The evidence directory must be new.

```sh
sh tests/lab/wireguard.sh --private-vnet /absolute/path/to/freesense /absolute/path/to/new-evidence
```

The fixture uses a router jail with private configuration and run directories. Two peer jails supply a WireGuard endpoint on WAN and a LAN echo server. It assigns an OPT interface, stages a keyless DOWN device, applies the confirmed firewall policy and exchanges real TCP and UDP traffic. It checks the source at the LAN service, denial of an adjacent port, unapproved key and excluded tunnel host, peer removal, cold-kernel recovery, protected backup/restore, unchanged PF identity and preservation of a foreign interface. The packet decoder checks WireGuard handshake and encrypted transport on the WAN. Secret keys stay inside the disposable fixture. The JSON records contain public identity fingerprints, counters and outcomes.

Run the IPv6 case on the same private VNET setup with `--private-vnet-ipv6`. It first proves IPv4 TCP and UDP, then applies System IPv6 with a link-local WAN gateway. The case verifies mixed inner and outer families, the connected IPv6-only tunnel, source and port exclusions, suspended traffic, restart and the encrypted IPv6 WAN capture.

The site-prefix case adds a fourth client behind the remote peer. Run
`wireguard.sh --private-vnet-sites /path/to/freesense /new/private/evidence`.
It exercises the gateway and route approvals, exact OPT service grants, a foreign
more-specific route, peer withdrawal and scoped replay of approved site routes.
The peer sources are independent IPv4 and IPv6 hosts on the branch link.

Use `--private-vnet-roaming` for authenticated mobile peers. One peer moves
between two permitted IPv4 addresses and UDP ports, then to an IPv6 address.
The case also checks an unknown identity, an origin outside the approved source
network, a narrowed listener policy, retained sibling settings, and return to a
fixed endpoint. The captured WAN link carries only the generated test traffic.
