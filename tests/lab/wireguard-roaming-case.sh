#!/bin/sh
# shellcheck disable=SC1091,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# The disposable three-VNET harness has completed two fixed-endpoint packet exchanges.
config fixed-port >/dev/null
restrict=$(firewall check | field candidate_sha256); firewall apply "$restrict" >/dev/null
wrong=$(config dynamic)
if client apply "$wrong" >"$EV/roaming-port-refusal.txt" 2>&1; then fail 'Fixed source port qualified as a roaming grant'; fi
grep -Fq 'unrestricted remote source port' "$EV/roaming-port-refusal.txt"
config fixed >/dev/null
second=$(config second); client prepare >/dev/null; client apply "$second" >/dev/null
config mobile-net >/dev/null
mobilepf=$(firewall check | field candidate_sha256); firewall apply "$mobilepf" >/dev/null
# Stop the remote initiator before replacing its configured fixed endpoint. Its first dynamic observation must be empty.
jexec "$peer" wg set wgtest0 peer "$pub" remove
mobile=$(config dynamic); client apply "$mobile" >/dev/null
selected=$(cat "$private/peer.pub"); sibling=$(cat "$private/other.pub")
observed() { jexec "$edge" wg show tun_wg0 endpoints | awk -v who="$1" '$1==who{print $2}'; }
test "$(observed "$selected")" = '(none)'; test "$(observed "$sibling")" = '198.51.100.1:51821'
current=198.51.100.1
move_peer() {
	next="$1"; port="$2"; key="$3"
	jexec "$peer" wg set wgtest0 peer "$pub" remove
	if [ "$next" != "$current" ]; then
		jexec "$peer" ifconfig "$other" inet "$current" -alias
		jexec "$peer" ifconfig "$other" inet "$next/24"
		current="$next"
	fi
	jexec "$peer" wg set wgtest0 private-key "$private/$key" listen-port "$port" peer "$pub" preshared-key "$private/psk" endpoint 198.51.100.2:51820 allowed-ips 192.0.2.2/32,10.80.0.1/32
}
move_peer 198.51.100.3 51901 peer.key
exchange roaming-first tcp 10.80.0.2 30088 pass
test "$(observed "$selected")" = '198.51.100.3:51901'; ready >"$EV/roaming-first.json"
move_peer 198.51.100.5 51902 peer.key
exchange roaming-second udp 10.80.0.2 30088 pass
test "$(observed "$selected")" = '198.51.100.5:51902'; ready >"$EV/roaming-second.json"
client apply "$mobile" >/dev/null
ready >"$EV/roaming-reapply.json"
test "$(observed "$selected")" = '198.51.100.5:51902'; test "$(observed "$sibling")" = '198.51.100.1:51821'
move_peer 198.51.100.9 51903 peer.key
exchange blocked-roaming-origin udp 10.80.0.2 30088 deny
test "$(observed "$selected")" = '198.51.100.5:51902'
/usr/bin/wg genkey >"$private/unknown.key"
move_peer 198.51.100.4 51904 unknown.key
exchange rejected-roaming-identity udp 10.80.0.2 30088 deny
test "$(observed "$selected")" = '198.51.100.5:51902'
move_peer 198.51.100.6 51905 peer.key
exchange roaming-recovered tcp 10.80.0.2 30088 pass
test "$(observed "$selected")" = '198.51.100.6:51905'
exchange roaming-opt-deny udp 10.80.0.2 30089 deny
# The same peer moves to IPv6 after independently confirming the IPv6 WAN permit and System owner.
jexec "$peer" wg set wgtest0 peer "$pub" remove
. "$component/tests/lab/wireguard-underlay6.sh"
config fixed-port >/dev/null; config mobile-net6 >/dev/null
mobilepf=$(firewall check | field candidate_sha256); firewall apply "$mobilepf" >/dev/null
edgecmd /usr/local/sbin/freesense-ipv6 start >"$EV/roaming-ipv6-owner.txt"
client apply "$(config revision)" >/dev/null
test "$(observed "$selected")" = '(none)'; test "$(observed "$sibling")" = '198.51.100.1:51821'
ready >"$EV/roaming-narrowed.json"
jexec "$peer" wg set wgtest0 peer "$pub" remove
jexec "$peer" wg set wgtest0 listen-port 51906 peer "$pub" preshared-key "$private/psk" endpoint '[2001:db8:2::2]:51820' allowed-ips 192.0.2.2/32,10.80.0.1/32
exchange roaming-v6 tcp 10.80.0.2 30088 pass
test "$(observed "$selected")" = '[2001:db8:2::1]:51906'
client apply "$(config revision)" >/dev/null
ready >"$EV/roaming-v6.json"; test "$(observed "$selected")" = '[2001:db8:2::1]:51906'
# A fresh lookup for a learned endpoint may not follow an unrelated inside route.
jexec "$edge" route -n add -inet6 -host 2001:db8:2::1 2001:db8:1::2 >/dev/null
if client apply "$(config revision)" >"$EV/roaming-route-refusal.txt" 2>&1; then fail 'A learned endpoint followed the inside link'; fi
jexec "$edge" route -n get -inet6 2001:db8:2::1 | grep -F '2001:db8:1::2' >"$EV/roaming-foreign-route.txt"
jexec "$edge" route -n delete -inet6 -host 2001:db8:2::1 2001:db8:1::2 >/dev/null
client prepare >/dev/null
jexec "$peer" wg set wgtest0 peer "$pub" remove
fixed=$(config fixed); client apply "$fixed" >/dev/null
test "$(observed "$selected")" = '198.51.100.1:51821'; test "$(observed "$sibling")" = '198.51.100.1:51821'
move_peer 198.51.100.1 51821 peer.key
exchange roaming-back-to-fixed udp 10.80.0.2 30088 pass
kill -INT "$tap_pid"; wait "$tap_pid"
test "$(firewall status | field active_sha256)" = "$mobilepf"
test -z "$(jexec "$edge" pfctl -q -sn)"
jexec "$edge" pfctl -vvsr >"$EV/roaming-policy.txt"
echo dynamic-endpoint-admission-identity-roaming-and-fixed-restoration-ok >>"$EV/steps.txt"
