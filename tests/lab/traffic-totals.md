# Traffic Totals on FreeBSD amd64

Run this on a disposable FreeBSD amd64 guest with the System PHP 8.6 runtime, VNET, epair and jail support. Place the matching `freesense/src` and `freesense-packages` source directories side by side. Extract the catalogue-verified FreeBSD vnStat and sqlite3 archives into a private prefix containing `bin/vnstat`, `sbin/vnstatd` and `lib/libsqlite3.so.*`. Verify the archives with `pkg checksum -c` against the signed catalogue before extraction.

```sh
mkdir -m 700 /tmp/traffic-totals-evidence
FREESENSE_TOTALS_LAB_EVIDENCE=/tmp/traffic-totals-evidence \
    sh freesense-packages/tests/lab/traffic-totals-vnet.sh --vnet-lab /path/to/extracted/usr/local
```

As root, the fixture creates a private filesystem, one accounting router and three isolated peer jails. It exercises the package rc script, the CLI, query projection, UID/GID, private SQLite generations, billing day and interface withdrawal. It sends synthetic traffic over all three links and checks the byte threshold in each stored period for both selected links. The fixture removes its jails, links and mounts on exit and retains reports in the supplied evidence directory. Inspect `persisted.txt`, `withdrawn.txt`, `restored.txt`, `reset.txt` and `owner.txt`.
