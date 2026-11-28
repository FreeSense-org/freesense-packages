#!/bin/sh
# shellcheck disable=SC1091,SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run with the extracted signed Avahi dependency prefix and mDNS Bridge executable.
set -eu
export LC_ALL=C
[ "$#" = 3 ] && [ "$1" = --vnet-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] &&
	[ "$(sysctl -n security.jail.jailed)" = 0 ] && [ -x "$2/sbin/avahi-daemon" ] && [ -x "$3" ] || exit 64
lab_mode=$1; avahi_prefix=$(realpath "$2"); mdns_binary=$(realpath "$3"); binary=$avahi_prefix/sbin/avahi-daemon
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd); fixtures="$src/freesense-packages/tests/lab"
wrapper=FreeSense-pkg-Avahi; daemon_name=avahi-daemon; cli_name=freesense-avahi; rc_name=freesense_avahi
policy_fixture=avahi-policy.php; evidence_dir=${FREESENSE_AVAHI_LAB_EVIDENCE:-}
. "$fixtures/discovery-vnet-setup.sh"
cp "$fixtures/mdns-policy.php" "$jroot/tmp/"
jexec "$router" php /tmp/mdns-policy.php setup "$la" "$oa" "$xa"
cli() { jexec "$router" /usr/local/sbin/freesense-avahi "$@"; }
bridge() { jexec "$router" /usr/local/sbin/freesense-mdns-bridge "$@"; }
policy() { jexec "$router" php /tmp/avahi-policy.php "$@"; }
rc() { jexec "$router" /usr/local/etc/rc.d/freesense_avahi "$@"; }
require_refusal() {
	if "$@"; then echo "Unexpected success for $*" >&2; exit 1; fi
}
cap() {
	jexec "$1" tcpdump -U -n -s 0 -i "$2" -w "$work/$3.pcap" 'udp port 5353' >"$work/$3.capture" 2>&1 &
	captures="$! $captures"; i=0
	until grep -q 'listening on' "$work/$3.capture"; do i=$((i+1)); [ "$i" -le 40 ] || exit 1; sleep .1; done
}
# Count only packets emitted by the given address, distinguishing peer probes from daemon output.
expect_wire() {
	count=$(awk -v source="$2.5353 >" -v record="$3" 'index($0, source) && index($0, record) { n++ } END { print n+0 }' "$work/$1.txt")
	[ "$count" = 0 ] && observed=no || observed=yes
	[ "$observed" = "$4" ] || { echo "Unexpected $1 from $2 matching '$3': $count" >&2; return 1; }
}
state="$jroot/var/run/freesense-avahi"
for mode in responder reflect filtered ipv4 ipv6 stopped; do
	if [ "$mode" = stopped ]; then
		rc stop; require_refusal cli status; [ ! -e "$state/active.json" ]
	else
		policy "$mode"; policy show > "$work/$mode.conf"
		if ! rc start; then
			if [ -f "$state/child.pid" ]; then
				pid=$(cat "$state/child.pid")
				jexec "$router" procstat -b "$pid"
				jexec "$router" procstat --libxo json -c "$pid"
				jexec "$router" sockstat -46 -p 5353
			fi
			cp "$work/$mode.conf" "$jroot/tmp/diagnostic.conf"
			jexec "$router" timeout 2 /usr/local/sbin/avahi-daemon --no-proc-title --debug -f /tmp/diagnostic.conf || true
			exit 1
		fi
		cli status; pid=$(cat "$state/child.pid"); cli apply; [ "$pid" = "$(cat "$state/child.pid")" ]
		if [ "$mode" = responder ]; then
			mv "$state/child.pid.supervisor" "$state/hold"
			require_refusal cli stop
			[ "$(cat "$state/child.pid")" = "$pid" ] && jexec "$router" kill -0 "$pid"
			mv "$state/hold" "$state/child.pid.supervisor"
			cli status
		fi
		jexec "$router" sockstat -46 -p 5353 > "$work/$mode-sockets.txt"
		jexec "$router" ps -o pid,euid,egid,comm -p "$pid" > "$work/$mode-owner.txt"
		grep -Eq ' +558 +558 +avahi-daemon' "$work/$mode-owner.txt"
		sleep 2.2
	fi
	cap "$lan" "$lp" "$mode-lan"; cap "$opt" "$op" "$mode-opt"; cap "$other" "$xp" "$mode-other"
	for af in 4 6; do
		if [ "$af" = 4 ]; then lsrc=192.0.2.2; osrc=198.51.100.2; xsrc=203.0.113.2
		else lsrc=2001:db8:1::2; osrc=2001:db8:2::2; xsrc=2001:db8:3::2; fi
		jexec "$lan" php "$fixtures/avahi-record.php" "$lsrc" "$lp"
		jexec "$other" php "$fixtures/avahi-record.php" "$xsrc" "$xp"
		for service in _ipp _ssh; do
			jexec "$lan" php "$fixtures/mdns-record.php" "$lsrc" "$lp" "$service" query
			jexec "$opt" php "$fixtures/mdns-record.php" "$osrc" "$op" "$service" answer
		done
	done
	sleep 1.5; stop_captures
	for side in lan opt other; do tcpdump -nn -t -vv -r "$work/$mode-$side.pcap" 2>/dev/null > "$work/$mode-$side.txt"; done
	for af in ipv4 ipv6; do
		if [ "$af" = ipv4 ]; then a=192.0.2.1; b=198.51.100.1; x=203.0.113.1; query='A (QM)? lab-avahi'; answer='(Cache flush) A 192.0.2.1'
		else a=2001:db8:1::1; b=2001:db8:2::1; x=2001:db8:3::1; query='AAAA (QM)? lab-avahi'; answer='(Cache flush) AAAA 2001:db8:1::1'; fi
		on=no; [ "$mode" != reflect ] && [ "$mode" != filtered ] && [ "$mode" != "$af" ] || on=yes
		published=no; [ "$mode" != responder ] || published=yes
		ssh=$on; [ "$mode" != filtered ] || ssh=no
		expect_wire "$mode-lan" "$a" "$answer" "$published"
		expect_wire "$mode-lan" "$a" "PTR lab-avahi._ssh." "$published"
		expect_wire "$mode-lan" "$a" 'PTR FreeSenseLab._ipp' "$on"
		expect_wire "$mode-lan" "$a" 'PTR FreeSenseLab._ssh' "$ssh"
		expect_wire "$mode-opt" "$b" 'PTR (QM)? _ipp' "$on"
		expect_wire "$mode-opt" "$b" 'PTR (QM)? _ssh' "$on"
		expect_wire "$mode-other" "$x" '' no
		if [ "$af" = ipv4 ]; then peer=203.0.113.2; else peer=2001:db8:3::2; fi
		expect_wire "$mode-other" "$peer" "$query" yes
	done
	echo "$mode passed selected-link publishing, reflected questions, allowed and other answers, and the excluded-link control in both families."
done
policy responder; cli apply; policy bridge-on; bridge apply; cli status; bridge status
policy bridge-off; policy reflect
require_refusal cli apply; bridge status; bridge apply; cli apply; cli status
policy responder; policy bridge-on
require_refusal bridge apply; cli status; cli apply; bridge apply; bridge status
policy bridge-off; bridge apply; policy off; cli apply; require_refusal cli status; require_refusal bridge status
echo "Avahi and mDNS allow responder coexistence and prevent both reflector cutovers until the active reflector stops."
