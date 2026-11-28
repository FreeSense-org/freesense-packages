#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by mdns-bridge.sh after its private router and three disconnected links are ready.
# External variables belong to the sourcing fixture. Pass PHP snippets literally.
# shellcheck disable=SC2154,SC2016
[ "$lab_mode" = --scoped-pf-lab ] && [ "$(jexec "$router" sysctl -n security.jail.jailed)" = 1 ] || exit 64
fw() { jexec "$router" /usr/local/sbin/freesense-firewall "$@"; }
pf() { jexec "$router" /sbin/pfctl "$@"; }
field() { php -r '$v=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR); echo $v[$argv[1]];' "$1"; }
first_id() { php -r '$v=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);echo $v["rules"][0]["id"];'; }
apply_phase() {
	fw list > "$work/$1-before.txt"
	php "$fixtures/mdns-firewall.php" "$1" < "$work/$1-before.txt" > "$work/$1-input.txt"
	revision=$(field revision < "$work/$1-before.txt")
	fw save "$revision" < "$work/$1-input.txt" > "$work/$1-saved.txt"
	fw check > "$work/$1-check.txt"
	hash=$(field candidate_sha256 < "$work/$1-check.txt")
	active=$(fw apply "$hash" | field active_sha256)
	[ "$active" = "$hash" ]
	fw status > "$work/$1-status.txt"
	[ "$(field active_sha256 < "$work/$1-status.txt")" = "$hash" ]
	pf -sr > "$work/$1-rules.txt"
	grep -q 'block drop all' "$work/$1-rules.txt"
	grep -q '192\.0\.2\.250' "$work/$1-rules.txt"
	echo "$1 checked and applied $hash"
}
linklocal() {
	jexec "$1" ifconfig "$2" inet6 | awk '/inet6 fe80:/ {print $2; found=1; exit} END {if (!found) exit 1}'
}
llan=$(linklocal "$lan" "$lp"); lopt=$(linklocal "$opt" "$op"); lother=$(linklocal "$other" "$xp")
send_record() { jexec "$1" php "$fixtures/mdns-record.php" "$2" "$3" "$4" "$5" "$6"; }
probe_phase() {
	phase=$1
	start_capture "$lan" "$lp" "$phase-lan"
	start_capture "$opt" "$op" "$phase-opt"
	start_capture "$other" "$xp" "$phase-other"
	for family in ipv4 ipv6; do
		if [ "$family" = ipv4 ]; then l=192.0.2.2; o=198.51.100.2; x=203.0.113.2
		else l=$llan; o=$lopt; x=$lother; fi
		send_record "$lan" "$l" "$lp" _ipp query 45353
		send_record "$lan" "$l" "$lp" _ssh query 45354
		send_record "$opt" "$o" "$op" _ipp answer 5353
		send_record "$other" "$x" "$xp" _ssh query 5353
	done
	# The IPv6 address is present on the peer, but this policy admits only its link-local sources.
	send_record "$lan" 2001:db8:1::2 "$lp" _ssh query 45353
	sleep 1
	stop_captures
	for side in lan opt other; do tcpdump -nn -t -v -r "$work/$phase-$side.pcap" 2>/dev/null > "$work/$phase-$side.txt"; done
	for group in 224.0.0.251 ff02::fb; do
		expect "$phase-lan" "$group" 'PTR (QM)? _ipp' 1
		expect "$phase-lan" "$group" 'PTR FreeSenseLab._ipp' "$3"
		expect "$phase-opt" "$group" 'PTR (QM)? _ipp' "$2"
		expect "$phase-opt" "$group" 'PTR (QM)? _ssh' 0
		expect "$phase-opt" "$group" 'PTR FreeSenseLab._ipp' 1
		expect "$phase-other" "$group" '' 1
	done
	pf -vvsr > "$work/$phase-counters.txt"
	echo "$phase IPv4/IPv6 captured LAN-to-OPT queries=$2, OPT-to-LAN advertisements=$3, excluded segment relays=0"
}
rule_packets() {
	awk -v verdict="$2" -v direction="$3" -v dev="$4" '
		/^@[0-9]+ / { take = index($0," "verdict" ") && index($0," "direction" ") && index($0," on "dev" ") && index($0,"fs12_local_"); }
		take && /Packets:/ {for (i=1;i<NF;++i) if ($i=="Packets:") {n+=$(i+1); break}}
		END {print n+0}' "$work/$1-counters.txt"
}
apply_phase base
baseline=$hash
original=$(first_id < "$work/base-saved.txt")
policy save both
rc start
cli status
pf -sr > "$work/package-start-rules.txt"
cmp "$work/base-rules.txt" "$work/package-start-rules.txt"
[ "$(fw status | field active_sha256)" = "$baseline" ]
probe_phase base 0 0
apply_phase ingress
probe_phase ingress 0 0
[ "$(rule_packets ingress pass in "$la")" -gt 0 ]
[ "$(rule_packets ingress block in "$la")" -gt 0 ]
apply_phase full
allowed=$hash
probe_phase full 1 1
[ "$(rule_packets full pass out "$oa")" -gt 0 ]
apply_phase withdraw
withdrawn=$hash
probe_phase withdraw 0 1
[ "$(first_id < "$work/withdraw-saved.txt")" = "$original" ]
[ "$(fw rollback "$withdrawn" | field active_sha256)" = "$allowed" ]
fw status > "$work/rollback-status.txt"
[ "$(field configured_sha256 < "$work/rollback-status.txt")" = "$withdrawn" ]
probe_phase rollback 1 1
# PF belongs only to this VNET. Empty its kernel instance to exercise recovery from the journal.
pf -d
pf -F states
pf -R -N -f /dev/null
i=0
until [ "$(pf -s info | awk '$1=="current" && $2=="entries" {print $3; exit}')" = 0 ]; do
	i=$((i+1)); [ "$i" -le 40 ] || exit 1; sleep 1
done
[ "$(fw recover | field active_sha256)" = "$allowed" ]
pf -sr > "$work/recover-rules.txt"
cmp "$work/full-rules.txt" "$work/recover-rules.txt"
probe_phase recovered 1 1
pf -sn > "$work/pre-refusal-nat.txt"
policy set-opt-gateway
fw status > "$work/refusal-status.txt"
[ -z "$(field active_sha256 < "$work/refusal-status.txt")" ]
if fw recover > "$work/refusal-recover.txt" 2>&1; then echo "Recovered a newly external OPT" >&2; exit 1; fi
pf -sr > "$work/refusal-rules.txt"
pf -sn > "$work/refusal-nat.txt"
cmp "$work/recover-rules.txt" "$work/refusal-rules.txt"
cmp "$work/pre-refusal-nat.txt" "$work/refusal-nat.txt"
policy unset-opt-gateway
[ "$(fw recover | field active_sha256)" = "$allowed" ]
cli status
rc stop
[ "$(fw status | field active_sha256)" = "$allowed" ]
echo "Local multicast save, activation, per-direction traffic, ordered block, rollback and recovery passed."
