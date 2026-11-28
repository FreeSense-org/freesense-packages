#!/bin/sh
# shellcheck disable=SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Private loopback-only VNET, simulated UPS, filtered devfs and a jail-local /sbin without shutdown.
set -eu
[ "$#" = 2 ] && [ "$1" = --dummy-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] &&
	[ "$(sysctl -n security.jail.jailed)" = 0 ] && [ -x "$2/libexec/nut/dummy-ups" ] || exit 64
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd)
prefix=$(realpath "$2"); work=$(mktemp -d /tmp/fs-nut.XXXXXXXX); root=$work/jail
mounts=''; name=fsnut_${work##*.}; jail_created=no
cleanup() {
	result=$?; trap - EXIT HUP INT TERM
	if [ "$jail_created" = yes ]; then jail -f /dev/null -r "$name" || result=1; fi
	mounted=no
	for dir in $mounts; do umount "$dir" || { result=1; mounted=yes; }; done
	if [ "$mounted" = no ]; then case "$work" in /tmp/fs-nut.????????) find "$work" -depth -delete;; *) result=1;; esac; fi
	exit "$result"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
umask 022
for d in bin sbin lib libexec opt usr etc/defaults var/run var/db var/log cf/conf/freesense tmp dev upstream prefix/bin prefix/sbin prefix/lib prefix/libexec/nut; do mkdir -p "$root/$d"; done
for d in bin lib libexec opt usr; do mount -t nullfs -o ro "/$d" "$root/$d"; mounts="$root/$d $mounts"; done
mount -t nullfs -o ro /usr/local "$root/upstream"; mounts="$root/upstream $mounts"
mount -t devfs devfs "$root/dev"; mounts="$root/dev $mounts"
devfs -m "$root/dev" rule apply hide
for f in null zero random urandom; do devfs -m "$root/dev" rule apply path "$f" unhide; done
for f in sysctl ifconfig; do install -m 0555 "/sbin/$f" "$root/sbin/"; done
cp /var/run/ld-elf.so.hints "$root/var/run/"
for f in rc.subr hosts services protocols netconfig; do cp "/etc/$f" "$root/etc/"; done
cp /etc/defaults/rc.conf "$root/etc/defaults/"
printf 'root:*:0:0::0:0:root:/root:/bin/sh\nnut:*:316:316::0:0:UPS:/nonexistent:/usr/sbin/nologin\n' >"$root/etc/master.passwd"
printf 'wheel:*:0:root\nnut:*:316:\n' >"$root/etc/group"
pwd_mkdb -p -d "$root/etc" "$root/etc/master.passwd"
cp -R "$src/freesense/src/usr/local/FreeSense" "$root/prefix/"
cp -R "$src/freesense-packages/sysutils/FreeSense-pkg-nut/files/usr/local/." "$root/prefix/"
cp "$src/freesense-packages/tests/lab/nut-policy.php" "$root/tmp/"
chmod 0555 "$root/prefix/sbin/freesense-ups" "$root/prefix/sbin/freesense-ups-power" "$root/prefix/etc/rc.d/freesense_ups"
for f in bin/upsc sbin/upsd sbin/upsmon libexec/nut/dummy-ups; do install -m 0555 "$prefix/$f" "$root/prefix/$f"; done
cp -P "$prefix/lib"/libupsclient.so.* "$root/prefix/lib/"
for original in /usr/local/lib/*; do
	leaf=${original##*/}; [ -e "$root/prefix/lib/$leaf" ] || [ -L "$root/prefix/lib/$leaf" ] || ln -s "/upstream/lib/$leaf" "$root/prefix/lib/$leaf"
done
ln -s /upstream/bin/php "$root/prefix/bin/php"
mount -t nullfs -o ro "$root/prefix" "$root/usr/local"; mounts="$root/usr/local $mounts"
jail -f /dev/null -c name="$name" path="$root" host.hostname="$name" persist vnet
jail_created=yes
jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
jexec "$name" ifconfig lo0 inet6 ::1 prefixlen 128
[ ! -x "$root/sbin/shutdown" ] && [ ! -e "$root/dev/usb" ]
cli() { jexec "$name" /usr/local/sbin/freesense-ups "$@"; }
jexec "$name" php /tmp/nut-policy.php dummy
cli apply
for i in $(jot 80); do
	cli status > "$work/online" || true
	grep -Fq '"summary":"Online"' "$work/online" && break
	sleep .12
done
cat "$work/online"
grep -Fq '"summary":"Online"' "$work/online"
pid=$(cat "$root/var/run/freesense-ups/monitor/child.pid"); cli apply
[ "$pid" = "$(cat "$root/var/run/freesense-ups/monitor/child.pid")" ]
jexec "$name" /usr/local/bin/upsc demo@127.0.0.1 battery.charge | grep -x 100
jexec "$name" sockstat -46l -P tcp -p 3493
if jexec "$name" /usr/local/sbin/freesense-ups-power; then exit 1; fi
[ ! -f "$root/var/run/freesense-ups/last-critical.json" ]
echo 'UPS Online, data connection, bounded public telemetry, idempotent apply and unconfirmed critical-action refusal passed.'
jexec "$name" ps ax -o pid,ppid,ruid,uid,comm
cli stop || { jexec "$name" php /tmp/nut-policy.php diagnose-stop; jexec "$name" ps ax -o pid,ppid,ruid,uid,comm; exit 1; }
if cli status; then exit 1; fi
cli apply || { jexec "$name" php /tmp/nut-policy.php diagnose-apply; exit 1; }
# The unused loopback endpoint reproduces an unavailable secondary without contacting an external device.
jexec "$name" php /tmp/nut-policy.php remote_nut
if cli apply; then exit 1; fi
for i in $(jot 70); do
	jexec "$name" /usr/local/bin/upsc -W 1 demo@127.0.0.1 ups.status > "$work/fallback" 2>/dev/null || true
	grep -qx OL "$work/fallback" && break
	sleep .1
done
grep -qx OL "$work/fallback"
cli status > "$work/pending" || true
grep -Fq '"state":"pending"' "$work/pending"
echo 'Unavailable secondary refused, prior isolated primary restored and saved draft remains pending.'
jexec "$name" php /tmp/nut-policy.php dummy
cli apply
# Remove only the managed data process, keeping its private VNET and the configured monitor.
lost=$(cat "$root/var/run/freesense-ups/server/child.pid")
jexec "$name" kill -TERM "$lost"
for i in $(jot 60); do [ ! -f "$root/var/run/freesense-ups/server/child.pid" ] && break; sleep .05; done
if cli status; then exit 1; fi
cli apply
for i in $(jot 60); do cli status > "$work/restored" || true; grep -Fq '"summary":"Online"' "$work/restored" && break; sleep .1; done
grep -Fq '"summary":"Online"' "$work/restored"
[ "$(cat "$root/var/run/freesense-ups/server/child.pid")" != "$lost" ]
# dummy-ups watches the protected .dev file. No SET, instant or shutdown command is sent to a UPS.
printf 'ups.model: Simulated UPS\nups.status: OB LB\nbattery.charge: 4\nbattery.runtime: 10\n' > "$root/var/run/freesense-ups-data/config/simulation.dev"
for i in $(jot 110); do
	[ -s "$root/var/run/freesense-ups/last-critical.json" ] && break
	sleep .35
done
cat "$root/var/run/freesense-ups/last-critical.json"
grep -Fq '"action":"monitor"' "$root/var/run/freesense-ups/last-critical.json"
[ ! -e "$root/sbin/shutdown" ]
echo 'A real simulated low-battery event reached the package callback and recorded monitoring only.'
jexec "$name" php /tmp/nut-policy.php disabled
cli apply || { jexec "$name" php /tmp/nut-policy.php diagnose-apply; jexec "$name" ps ax -o pid,ppid,ruid,uid,comm; exit 1; }
cli status | grep -F '"state":"disabled"'
[ ! -f "$root/var/run/freesense-ups-data/config/upsmon.conf" ]
echo 'Stop, restart and disabled cleanup passed.'
if jexec "$name" pgrep -x upsmon >/dev/null || jexec "$name" pgrep -x upsd >/dev/null || jexec "$name" pgrep -x dummy-ups >/dev/null; then exit 1; fi
