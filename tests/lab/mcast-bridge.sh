#!/bin/sh
# shellcheck disable=SC1091,SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Use the corrected daemon and upstream's mcast-sr subscriber in the private discovery lab.
set -eu
export LC_ALL=C
[ "$#" = 3 ] && [ "$1" = --scoped-pf-lab ] && [ -x "$2" ] && [ -x "$3" ] && [ "$(uname -s)" = FreeBSD ] &&
	[ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
lab_mode=$1; binary=$(realpath "$2"); subscriber=$(realpath "$3")
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd); fixtures="$src/freesense-packages/tests/lab"
wrapper=FreeSense-pkg-mcast-bridge; daemon_name=mcast-bridge; cli_name=freesense-mcast-bridge
rc_name=freesense_mcast_bridge; policy_fixture=mcast-policy.php; evidence_dir=${FREESENSE_MCAST_LAB_EVIDENCE:-}
. "$fixtures/discovery-vnet-setup.sh"
policy() { jexec "$router" /usr/local/bin/php /tmp/mcast-policy.php "$@"; }
cli() { jexec "$router" /usr/local/sbin/freesense-mcast-bridge "$@"; }
rc() { jexec "$router" /usr/local/etc/rc.d/freesense_mcast_bridge "$@"; }
group() { if [ "$1" = 4 ]; then echo "239.192.76.$2"; else echo "ff15::760$2"; fi; }
membership() {
	jexec "$1" ifmcstat -i "$2" | awk -v want="$3" '$1=="group" && ($2==want || index($2,want "%")==1) {present=1} END{exit !present}'
}
await_group() {
	for _ in $(jot 100); do
		present=no; if membership "$1" "$2" "$3"; then present=yes; fi
		[ "$present" != "$4" ] || return 0
		sleep .2
	done
	jexec "$1" ifmcstat -i "$2" >"$work/missing-membership.txt"
	echo "Expected $3 on $2: $4" >&2; return 1
}
capture() {
	# MLD reports follow a Hop-by-Hop header, so the fixed-offset icmp6 filter would omit them.
	jexec "$1" tcpdump -n -p --immediate-mode -U -s 512 -i "$2" -w "$work/$3.pcap" 'udp or igmp or ip6' >"$work/$3.capture" 2>&1 &
	captures="$! $captures"
	for _ in $(jot 35); do grep -q 'listening on' "$work/$3.capture" && return 0; sleep .1; done; return 1
}
send() {
	case "$1" in lan) jailname=$lan; dev=$lp;; opt) jailname=$opt; dev=$op;; excluded) jailname=$other; dev=$xp;; esac
	jexec "$jailname" /usr/local/bin/php "$fixtures/mcast-packet.php" "$dev" "$2" "$3" "$4" "$5"
}
both() { for family in 4 6; do send "$1" "$family" "$2" "$3" "$4-v$family"; done; }
subscribe() {
	jexec "$opt" "$subscriber" "-$1" -n -i "$op" -p 17501 "$(group "$1" 2)" >"$work/subscriber-$1.txt" 2>&1 &
	sub_pid=$!
	await_group "$opt" "$op" "$(group "$1" 2)" yes; await_group "$router" "$la" "$(group "$1" 2)" yes
}
unsubscribe() {
	kill -TERM "$2"; wait "$2" || true
	await_group "$opt" "$op" "$(group "$1" 2)" no; await_group "$router" "$la" "$(group "$1" 2)" no
}

policy setup "$la" "$oa" "$xa"; policy channels
jexec "$opt" ifconfig "$op" inet6 | awk '$1=="inet6" && $2 ~ /^fe80:/ {sub(/%.*/,"",$2);print $2}' >"$work/subscriber-linklocal.txt"
test -s "$work/subscriber-linklocal.txt"
for name in "$lan" "$opt" "$other"; do
	case "$name" in "$lan") dev=$lp;; "$opt") dev=$op;; *) dev=$xp;; esac
	jexec "$name" route -6 add -net ff00::/8 -iface "$dev" >/dev/null
done
capture "$lan" "$lp" lan; capture "$opt" "$op" opt; capture "$other" "$xp" excluded
rc start; cli status
state="$jroot/var/run/freesense-mcast-bridge"; cp "$state/active.conf" "$work/active.conf"
pid=$(cat "$state/bridge.pid"); cli apply; [ "$pid" = "$(cat "$state/bridge.pid")" ] || exit 1
for family in 4 6; do
	await_group "$router" "$la" "$(group "$family" 1)" yes
	await_group "$router" "$la" "$(group "$family" 2)" no
done
both lan 1 17500 static; both lan 1 17502 wrong-port; both opt 1 17500 reverse; both excluded 1 17500 excluded
both lan 2 17501 absent
subscribe 4; v4pid=$sub_pid; both lan 2 17501 member4
subscribe 6; v6pid=$sub_pid; both lan 2 17501 members
both opt 2 17501 dynamic-reverse
unsubscribe 4 "$v4pid"; both lan 2 17501 member6
unsubscribe 6 "$v6pid"; both lan 2 17501 left
# Characterize the stock daemon against the private VNET's PF rather than assuming how it receives or transmits packets.
printf 'block drop all\n' | jexec "$router" pfctl -q -f -
jexec "$router" pfctl -qe; jexec "$router" pfctl -sr >"$work/filter.txt"
both lan 1 17500 block-all
cat <<RULES | jexec "$router" pfctl -q -f -
block drop all
pass in quick on $la inet proto udp from 192.0.2.0/24 to 239.192.76.1 port 17500 no state
pass out quick on $oa inet proto udp from 198.51.100.1 port 17500 to 239.192.76.1 port 17500 no state
pass in quick on $la inet6 proto udp from 2001:db8:1::/64 to ff15::7601 port 17500 no state
pass out quick on $oa inet6 proto udp from 2001:db8:2::1 port 17500 to ff15::7601 port 17500 no state
RULES
jexec "$router" pfctl -sr >"$work/scoped-filter.txt"
both lan 1 17500 scoped-in; both opt 1 17500 scoped-back
jexec "$router" pfctl -qd; jexec "$router" pfctl -q -f /dev/null
both lan 1 17500 reopened
rc stop; if cli status; then exit 1; else [ "$?" = 1 ]; fi
both lan 1 17500 stopped; sleep .4; stop_captures
for side in lan opt excluded; do
	tcpdump -nn -e -t -v -r "$work/$side.pcap" 2>/dev/null >"$work/$side.txt"
	tcpdump -nn -A -r "$work/$side.pcap" 'udp and dst portrange 17500-17502' 2>/dev/null >"$work/$side-payload.txt"
done
count_on() { awk -v which="FS12-MCAST-$2" 'index($0,which){n++}END{print n+0}' "$work/$1-payload.txt"; }
check() {
	phase=$1; family=$2; shift 2
	for side in lan opt excluded; do
		actual=$(count_on "$side" "$phase-v$family")
		[ "$actual" = "$1" ] || { echo "Unexpected $side copy count for $phase IPv$family: $actual, expected $1" >&2; return 1; }
		shift
	done
}
for family in 4 6; do
	check static "$family" 1 1 0; check wrong-port "$family" 1 0 0; check reverse "$family" 0 1 0
	check excluded "$family" 0 0 1; check absent "$family" 1 0 0; check members "$family" 1 1 0
	check dynamic-reverse "$family" 0 1 0; check scoped-in "$family" 1 1 0; check scoped-back "$family" 0 1 0
	check left "$family" 1 0 0; check reopened "$family" 1 1 0; check stopped "$family" 1 0 0
	check block-all "$family" 1 0 0
done
check member4 4 1 1 0; check member4 6 1 0 0; check member6 4 1 0 0; check member6 6 1 1 0
echo 'PASS static, dynamic IGMP/MLD, direction, wrong port, excluded link and stop against all three packet captures.'
