#!/bin/sh
# shellcheck disable=SC1091,SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise the installed CLI and rc service between three private VNET segments.
set -eu
export LC_ALL=C
[ "$#" = 2 ] && [ -x "$2" ] && [ "$(uname -s)" = FreeBSD ] &&
	[ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
case "$1" in --vnet-lab|--scoped-pf-lab) ;; *) exit 64 ;; esac
lab_mode=$1
binary=$(realpath "$2")
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd)
fixtures="$src/freesense-packages/tests/lab"
wrapper=FreeSense-pkg-mDNS-Bridge
daemon_name=mdns-bridge
cli_name=freesense-mdns-bridge
rc_name=freesense_mdns_bridge
policy_fixture=mdns-policy.php
evidence_dir=${FREESENSE_MDNS_LAB_EVIDENCE:-}
. "$fixtures/discovery-vnet-setup.sh"
cli() { jexec "$router" /usr/local/sbin/freesense-mdns-bridge "$@"; }
rc() { jexec "$router" /usr/local/etc/rc.d/freesense_mdns_bridge "$@"; }
policy() { jexec "$router" /usr/local/bin/php /tmp/mdns-policy.php "$@"; }
policy setup "$la" "$oa" "$xa"
start_capture() {
	jexec "$1" tcpdump -U -n -s 0 -i "$2" -w "$work/$3.pcap" 'udp dst port 5353' >"$work/$3.capture" 2>&1 &
	captures="$! $captures"
	i=0
	until grep -q 'listening on' "$work/$3.capture"; do
		i=$((i+1)); [ "$i" -le 40 ] || { cat "$work/$3.capture"; exit 1; }; sleep .1
	done
}
packets() {
	for af in 4 6; do
		if [ "$af" = 4 ]; then lsrc=192.0.2.2; osrc=198.51.100.2; xsrc=203.0.113.2
		else lsrc=2001:db8:1::2; osrc=2001:db8:2::2; xsrc=2001:db8:3::2; fi
		for service in _ipp _ssh; do
			jexec "$lan" php "$fixtures/mdns-record.php" "$lsrc" "$lp" "$service" query
			jexec "$opt" php "$fixtures/mdns-record.php" "$osrc" "$op" "$service" answer
		done
		jexec "$other" php "$fixtures/mdns-record.php" "$xsrc" "$xp" _ipp query
	done
}
expect() {
	count=$(awk -v dest="> $2.5353:" -v record="$3" 'index($0,dest) && index($0,record) { n++ } END { print n+0 }' "$work/$1.txt")
	[ "$count" -eq "$4" ] || { echo "$1 ($2) expected $4 of '$3', saw $count" >&2; cat "$work/$1.txt"; exit 1; }
}
if [ "$lab_mode" = --scoped-pf-lab ]; then
	# shellcheck source=/dev/null
	. "$fixtures/mdns-firewall.sh"
	exit 0
fi
for mode in ipv4 ipv6 both stopped; do
	if [ "$mode" = stopped ]; then
		rc stop
		if cli status; then echo "Stopped bridge reported active" >&2; exit 1; else [ "$?" = 1 ]; fi
	else
		policy save "$mode"
		if [ "$mode" = ipv4 ]; then rc start; else cli apply; fi
		cli status
		state="$jroot/var/run/freesense-mdns-bridge"
		cp "$state/active.conf" "$work/$mode.conf"
		pid=$(cat "$state/native.pid")
		cli apply
		policy stale
		[ "$(cat "$state/native.pid")" = "$pid" ] || { echo "Equivalent apply restarted the bridge" >&2; exit 1; }
		echo "$mode PID $pid"
		jexec "$router" sockstat -46 -p 5353
		for device in "$la" "$oa" "$xa"; do
			jexec "$router" ifmcstat -i "$device" > "$work/$mode-$device-groups.txt"
			echo "$device multicast groups"
			grep -Ei 'group (224\.0\.0\.251|ff02::fb)' "$work/$mode-$device-groups.txt" || true
		done
	fi
	start_capture "$lan" "$lp" "$mode-lan"
	start_capture "$opt" "$op" "$mode-opt"
	start_capture "$other" "$xp" "$mode-other"
	packets
	sleep 1
	stop_captures
	for side in lan opt other; do tcpdump -nn -t -v -r "$work/$mode-$side.pcap" 2>/dev/null > "$work/$mode-$side.txt"; done
	for af in ipv4 ipv6; do
		if [ "$af" = ipv4 ]; then group=224.0.0.251; else group=ff02::fb; fi
		expected=0
		if [ "$mode" = "$af" ] || [ "$mode" = both ]; then expected=1; fi
		expect "$mode-lan" "$group" 'PTR FreeSenseLab._ipp' "$expected"
		expect "$mode-lan" "$group" 'PTR FreeSenseLab._ssh' 0
		expect "$mode-lan" "$group" 'PTR (QM)? _ipp' 1
		expect "$mode-opt" "$group" 'PTR (QM)? _ipp' "$expected"
		expect "$mode-opt" "$group" 'PTR (QM)? _ssh' "$expected"
		expect "$mode-opt" "$group" 'PTR FreeSenseLab._ssh' 1
		expect "$mode-other" "$group" '' 1
	done
	echo "$mode packet captures passed for both families."
done
echo "Installed mDNS CLI, rc, family selection, service filtering, unselected segment and stop passed."
