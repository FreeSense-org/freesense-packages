# Avahi native acceptance

Use a disposable amd64 FreeBSD host with PHP 8.6, VNET jails, epair, nullfs and devfs. Extract the signed `net/avahi-app` package and its runtime libraries into a private prefix. Provide the signed `mdns-bridge` executable for the co-installation checks. Both dependency archives must match the signed FreeBSD repository catalogue.

From the checked-out component workspace, run as root:

```sh
mkdir -m 700 /tmp/avahi-evidence
FREESENSE_AVAHI_LAB_EVIDENCE=/tmp/avahi-evidence sh freesense-packages/tests/lab/avahi.sh --vnet-lab /path/to/extracted/usr/local /path/to/mdns-bridge
```

The fixture creates a private router filesystem and three disconnected VNET peers, gives Avahi the signed port's uid and gid, and exercises its installed provider, rc service and CLI. Captures check host and SSH service publishing, both directions of reflection, filtered advertisements, single-family operation, an excluded link and shutdown. The last phase checks that a running mDNS Bridge and a running Avahi reflector each prevent an unsafe changeover. Ordinary Avahi publishing can run alongside the mDNS Bridge. The package owns no PF rules. Production operators authorize UDP 5353 on the chosen links through the System rule editor.
