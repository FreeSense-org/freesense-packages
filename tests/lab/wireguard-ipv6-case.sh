#!/bin/sh
# shellcheck disable=SC1091,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# The caller has already verified IPv4 TCP and UDP in these three isolated VNETs.
. "$component/tests/lab/wireguard-underlay6.sh"
config ipv6-rules >/dev/null
wanted=$(config dual)
client stop >/dev/null; client prepare >/dev/null
filter6=$(firewall check | field candidate_sha256)
firewall apply "$filter6" >"$EV/confirmed6.json"
edgecmd /usr/local/sbin/freesense-ipv6 start >"$EV/ipv6-owner.txt"
jexec "$edge" route -n get -inet6 default | awk '/gateway:|interface:/ { print }' >"$EV/scoped-gateway.txt"
grep -F "$wan_gw%$pair" "$EV/scoped-gateway.txt" >/dev/null
jexec "$lan" route -n add -inet6 -net fd12:40::/64 2001:db8:1::1 >/dev/null
client apply "$wanted" >/dev/null
ready >"$EV/dual.json"
jexec "$peer" ifconfig wgtest0 inet6 -ifdisabled
jexec "$peer" ifconfig wgtest0 inet6 fd12:40::2/64 alias
jexec "$peer" ifconfig wgtest0 inet6 fd12:40::3/128 alias
jexec "$peer" route -n add -inet6 -host 2001:db8:1::2 -iface wgtest0 >/dev/null
remote6() {
	jexec "$peer" wg set wgtest0 peer "$pub" remove
	jexec "$peer" wg set wgtest0 peer "$pub" preshared-key "$private/psk" endpoint '[2001:db8:2::2]:51820' allowed-ips 192.0.2.2/32,10.80.0.1/32,2001:db8:1::2/128,fd12:40::1/128
}
jexec "$peer" tcpdump -n -p -i "$other" -s 512 --immediate-mode -U -w "$EV/outside6.pcap" \
	'ip6 and (udp port 51820 or tcp port 30088 or udp port 30088 or udp port 30089)' >"$EV/tap6.txt" 2>&1 &
v6tap=$!
for _ in $(jot 25); do grep -q 'listening on' "$EV/tap6.txt" && break; sleep .1; done
grep -q 'listening on' "$EV/tap6.txt"
remote6
exchange four-over-six udp 10.80.0.2 30088 pass
exchange six-over-six tcp fd12:40::2 30088 pass
exchange six-udp udp fd12:40::2 30088 pass
exchange six-denied-port udp fd12:40::2 30089 deny
exchange six-excluded-host udp fd12:40::3 30088 deny
ready >"$EV/dual-handshake.json"
client apply "$wanted" >/dev/null
ready >"$EV/dual-retry.json"
if [ -f "$component/tests/lab/wireguard-sites-case.sh" ]; then
	. "$component/tests/lab/wireguard-sites-case.sh"
	return
fi
once=$(config only6); client apply "$once" >/dev/null
test -z "$(jexec "$edge" ifconfig tun_wg0 | awk '$1=="inet" {print}')"
jexec "$edge" ifconfig tun_wg0 | grep 'fd12:40::1' >"$EV/owned-ipv6.txt"
remote6
exchange ipv6-only udp fd12:40::2 30088 pass
jexec "$peer" wg set wgtest0 peer "$pub" endpoint 198.51.100.2:51820
four=$(config outer4); client apply "$four" >/dev/null
exchange six-over-four tcp fd12:40::2 30088 pass
test "$(config outer6)" = "$once"; client apply "$once" >/dev/null
disabled=$(config disable); client apply "$disabled" >/dev/null
remote6
exchange suspended-six udp fd12:40::2 30088 deny
test "$(config enable)" = "$once"; client apply "$once" >/dev/null
remote6
exchange resumed-six udp fd12:40::2 30088 pass
client stop >/dev/null; client prepare >/dev/null; client start >/dev/null
remote6
exchange restarted-six udp fd12:40::2 30088 pass
ready >"$EV/ipv6-restart.json"
kill -INT "$v6tap"; wait "$v6tap"
test "$(firewall status | field active_sha256)" = "$filter6"
test -z "$(jexec "$edge" pfctl -q -sn)"
echo ipv6-mixed-families-default-deny-scoped-gateway-pf-and-restart-ok >>"$EV/steps.txt"
