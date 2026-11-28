# Multicast Bridge native regression

Use a disposable FreeBSD amd64 host with VNET jails, PF, BPF, `tcpdump`, PHP 8.6 and the System and Optional source components next to each other. Supply the corrected `net/freesense-mcast-bridge` executable and the `mcast-sr` subscriber from the signed FreeBSD `net/mcast-bridge` package. The subscriber may be extracted into a temporary directory.

From the parent of the two component directories, run as root. The evidence directory must exist before running the test.

```sh
mkdir -m 700 /var/tmp/mcast-bridge-evidence
FREESENSE_MCAST_LAB_EVIDENCE=/var/tmp/mcast-bridge-evidence \
    sh freesense-packages/tests/lab/mcast-bridge.sh --scoped-pf-lab \
    /usr/local/libexec/freesense/mcast-bridge /path/to/extracted/usr/local/bin/mcast-sr
```

The harness creates a private router and three peer networks. It runs the package CLI and rc service, verifies directional IPv4 and IPv6 traffic, joins and leaves each dynamic group independently, and counts identified payloads in every Ethernet capture. The unselected link, unconfigured UDP port, reverse direction and stopped service all have negative controls. A separate fixture enables PF inside the router VNET, measures a deny-all policy and then permits only the configured UDP directions. The harness removes its VNETs, capture processes, links and mounts when finished.
