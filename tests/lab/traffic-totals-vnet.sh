#!/bin/sh
# shellcheck disable=SC1091,SC2016,SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Verify signed vnStat, the installed package, live traffic increments and retained native histories.
set -eu
export LC_ALL=C
[ "$#" = 2 ] && [ "$1" = --vnet-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] &&
	[ "$(sysctl -n security.jail.jailed)" = 0 ] && [ -x "$2/sbin/vnstatd" ] && [ -x "$2/bin/vnstat" ] || exit 64
lab_mode=$1; prefix=$(realpath "$2"); binary=$prefix/sbin/vnstatd
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd); fixtures="$src/freesense-packages/tests/lab"
wrapper=FreeSense-pkg-Status_Traffic_Totals; daemon_name=vnstatd; native_binary_path=sbin/vnstatd
cli_name=freesense-traffic-totals; rc_name=freesense_traffic_totals; policy_fixture=traffic-totals-policy.php
evidence_dir=${FREESENSE_TOTALS_LAB_EVIDENCE:-}
package_accounts() {
	printf 'vnstat:*:284:284::0:0:vnStat Network Monitor:/nonexistent:/usr/sbin/nologin\n' >> "$jroot/etc/master.passwd"
	printf 'vnstat:*:284:\n' >> "$jroot/etc/group"
}
package_libraries() {
	install -d -m 0755 "$jroot/prefix/lib"
	cp -P "$prefix/lib"/libsqlite3.so.* "$jroot/prefix/lib/"
	chmod 0555 "$jroot/prefix/lib"/libsqlite3.so.*
	chmod 0444 "$jroot/var/run/ld-elf.so.hints"
	for original in /usr/local/lib/*; do
		leaf=${original##*/}
		[ -e "$jroot/prefix/lib/$leaf" ] || [ -L "$jroot/prefix/lib/$leaf" ] || ln -s "/upstream/lib/$leaf" "$jroot/prefix/lib/$leaf"
	done
	install -m 0555 "$prefix/bin/vnstat" "$jroot/prefix/bin/vnstat"
	chmod 0755 "$jroot" "$jroot/etc" "$jroot/var" "$jroot/var/db" "$jroot/var/run" "$jroot/prefix" "$jroot/prefix/bin" "$jroot/prefix/sbin" "$jroot/dev"
}
. "$fixtures/discovery-vnet-setup.sh"
cli() { jexec "$router" /usr/local/sbin/freesense-traffic-totals "$@"; }
rc() { jexec "$router" /usr/local/etc/rc.d/freesense_traffic_totals "$@"; }
policy() { jexec "$router" php /tmp/traffic-totals-policy.php "$@"; }
probe() { jexec "$1" ping -n -q -c 160 -i .005 -s 1200 "$2" >> "$work/traffic.txt"; }
capture() { policy show > "$work/$1.txt"; }
check_bytes() {
	php -r '$v=json_decode(file_get_contents($argv[1]),true,flags:JSON_THROW_ON_ERROR); $h=$v["history"]; if ($h["state"]!=="available") throw new Exception("history unavailable"); foreach (["hour","day","month","top"] as $p) { $r=$h["periods"][$p][$argv[2]]??[]; if (!$r) throw new Exception("missing ".$p); $rx=array_sum(array_column($r,"rx")); $tx=array_sum(array_column($r,"tx")); if ($rx<180000 || $tx<180000) throw new Exception("traffic below minimum in ".$p.": ".$rx." ".$tx); }' "$work/$1.txt" "$2"
}
policy setup "$la" "$oa"
policy enable
if ! rc start; then
	config=$(find "$jroot/var/db/freesense-traffic-totals" -name vnstat.conf | head -1)
	if [ -n "$config" ]; then
		config=${config#"$jroot"}
		jexec "$router" /usr/sbin/chroot -u vnstat -g vnstat -G vnstat / /usr/bin/id || true
		jexec "$router" /usr/sbin/chroot -u vnstat -g vnstat -G vnstat / /usr/local/sbin/vnstatd --config "$config" --noadd --initdb || true
		jexec "$router" /usr/sbin/chroot -u vnstat -g vnstat -G vnstat / /usr/local/bin/vnstat --config "$config" --dbiflist 1 || true
	fi
	exit 1
fi
cli status
pid=$(cat "$jroot/var/run/freesense-traffic-totals/child.pid"); cli apply
[ "$pid" = "$(cat "$jroot/var/run/freesense-traffic-totals/child.pid")" ]
jexec "$router" ps -o pid,euid,egid,command -p "$pid" > "$work/owner.txt"; grep -Eq ' +284 +284 ' "$work/owner.txt"
policy known > "$work/known.txt"
for device in "$la" "$oa"; do grep -Fxq "$device" "$work/known.txt"; done
if grep -Fxq "$xa" "$work/known.txt"; then exit 1; fi
sleep 6
probe "$lan" 192.0.2.1; probe "$opt" 198.51.100.1; probe "$other" 203.0.113.1
sleep 7
rc stop; capture persisted; check_bytes persisted wan; check_bytes persisted lan
policy disable; cli apply; capture disabled; check_bytes disabled wan
policy enable; rc start; policy unbind; cli apply
policy known > "$work/withdrawn.txt"; grep -Fxq "retired-$oa" "$work/withdrawn.txt"
if grep -Fxq "$oa" "$work/withdrawn.txt"; then exit 1; fi
capture withdrawn-history; php -r '$v=json_decode(file_get_contents($argv[1]),true,flags:JSON_THROW_ON_ERROR); if(isset($v["history"]["periods"]["day"]["lan"])) exit(1);' "$work/withdrawn-history.txt"
policy rebind; policy billing; cli apply; policy known > "$work/restored-names.txt"; grep -Fxq "$oa" "$work/restored-names.txt"
capture restored; check_bytes restored lan
policy reset; cli apply; sleep 1; rc stop; capture reset
php -r '$v=json_decode(file_get_contents($argv[1]),true,flags:JSON_THROW_ON_ERROR); if($v["history"]["state"]!=="available") exit(1); foreach($v["history"]["periods"]["day"] as $rows) if(array_sum(array_column($rows,"rx"))>20000) exit(1);' "$work/reset.txt"
[ "$(find "$jroot/var/db/freesense-traffic-totals" -name vnstat.db | wc -l | tr -d ' ')" = 2 ]
echo "FreeBSD vnStat verified real RX/TX in all four periods, assigned-only collection, native owner and PID, graceful persistence, rebind, billing cutover and a separate reset generation."
