#!/bin/sh
# shellcheck disable=SC1091,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# The edge jail has a private root, VNET, /cfg, /var/run and device tree.
pw usershow unbound | awk -F: '{print $1":*:"$3":"$4"::0:0:Resolver:/var/empty:/usr/sbin/nologin"}' >>"$jroot/etc/master.passwd"
pw groupshow unbound >>"$jroot/etc/group"
pwd_mkdb -p -d "$jroot/etc" "$jroot/etc/master.passwd"
resolver() { edgecmd /usr/local/sbin/freesense-resolver "$@"; }
refresh() { sleep 1.1; client refresh >/dev/null; }
lookup() { config "$1" >/dev/null; resolver apply >/dev/null; }
selected=$(cat "$private/peer.pub"); sibling=$(cat "$private/other.pub")
observed() { jexec "$edge" wg show tun_wg0 endpoints | awk -v k="$1" '$1==k{print $2}'; }
config second >/dev/null; config mobile-net >/dev/null; config local-dns >/dev/null
policy=$(firewall check | field candidate_sha256); firewall apply "$policy" >/dev/null
config hostname >/dev/null; config system-slow >/dev/null; saved=$(config track-dns)
lookup dns-original
jexec "$edge" /bin/timeout 3 /usr/bin/drill -4 branch.vpn.test. A @127.0.0.1 >"$EV/local-query.txt"
client apply "$saved" >/dev/null; ready >"$EV/original.json"
test "$(observed "$selected")" = '198.51.100.1:51821'
exchange hostname-original tcp 10.80.0.2 30088 pass
# The same saved package revision tracks later System changes; no reassignment or package apply is needed.
lookup dns-lan; refresh; test "$(observed "$selected")" = '198.51.100.1:51821'
config system-fast >/dev/null
refresh; test -z "$(observed "$selected")" && test "$(client revision | field revision)" = "$saved"
lookup dns-original; refresh; test "$(observed "$selected")" = '198.51.100.1:51821'
# Withholding the out-of-policy address removed the old cryptographic session at the edge.
renew_session
echo system-cadence-long-to-short-ok >>"$EV/steps.txt"
resolver stop >/dev/null; refresh; ready >"$EV/retained.json"
grep -Fq 'Retained after lookup failure' "$EV/retained.json"
test "$(observed "$selected")" = '198.51.100.1:51821'
exchange resolver-unavailable udp 10.80.0.2 30088 pass
lookup dns-lan; refresh; ready >"$EV/withheld.json"
test -z "$(observed "$selected")"; test "$(observed "$sibling")" = '198.51.100.1:51821'
grep -Fq 'Outside approved policy' "$EV/withheld.json"
exchange denied-rebind udp 10.80.0.2 30088 deny
# DNS ownership cannot restore a fixed peer removed by another native action.
jexec "$edge" wg set tun_wg0 peer "$sibling" remove
refresh; test -z "$(observed "$sibling")"
client apply "$saved" >/dev/null; test "$(observed "$sibling")" = '198.51.100.1:51821' 
# A newly allowed numeric WAN address must become the peer endpoint without a package draft change.
jexec "$peer" ifconfig "$other" inet 198.51.100.1 -alias
jexec "$peer" ifconfig "$other" inet 198.51.100.3/24
lookup dns-other; refresh; test "$(observed "$selected")" = '198.51.100.3:51821'
test "$(client revision | field revision)" = "$saved"
renew_session
exchange hostname-move tcp 10.80.0.2 30088 pass
lookup dns-empty; refresh; ready >"$EV/no-address.json"
grep -Fq 'No address' "$EV/no-address.json"; test -z "$(observed "$selected")"
lookup dns-other; refresh; test "$(observed "$selected")" = '198.51.100.3:51821'
manual=$(config manual-dns); refresh
ready >"$EV/draft-pending.json"; grep -Fq 'Draft changed; apply required' "$EV/draft-pending.json"
test -z "$(observed "$selected")"; test "$(observed "$sibling")" = '198.51.100.1:51821'
client apply "$manual" >/dev/null; lookup dns-lan; refresh
test "$(observed "$selected")" = '198.51.100.3:51821'; client apply "$manual" >/dev/null
test -z "$(observed "$selected")"; test "$(firewall status | field active_sha256)" = "$policy"
# Approve a second WAN family and confirm only that literal before switching the remote transport.
. "$component/tests/lab/wireguard-underlay6.sh"
config mobile-net6 >/dev/null; policy=$(firewall check | field candidate_sha256); firewall apply "$policy" >/dev/null
edgecmd /usr/local/sbin/freesense-ipv6 start >/dev/null
lookup dns-v6; config fast-dns >/dev/null; client apply "$(config revision)" >/dev/null
test "$(observed "$selected")" = '[2001:db8:2::1]:51821'
jexec "$peer" wg set wgtest0 peer "$pub" remove
jexec "$peer" wg set wgtest0 peer "$pub" preshared-key "$private/psk" endpoint '[2001:db8:2::2]:51820' allowed-ips 192.0.2.2/32,10.80.0.1/32
exchange hostname-aaaa udp 10.80.0.2 30088 pass
ready >"$EV/ipv6.json"
# Exercise a confirmed DNS-only tunnel with no usable address, then recover via the armed timer.
saved=$(config remove-second); lookup dns-empty; client apply "$saved" >/dev/null; ready >"$EV/parked.json"
test -z "$(jexec "$edge" wg show tun_wg0 peers)"; test "$(jexec "$edge" ifconfig tun_wg0 | head -1 | grep 'flags=.*<UP,' || true)" = ''
lookup dns-v6; refresh; test "$(observed "$selected")" = '[2001:db8:2::1]:51821'
# The previous per-peer session was intentionally retired with the DNS-only tunnel.
jexec "$peer" wg set wgtest0 peer "$pub" remove
jexec "$peer" wg set wgtest0 peer "$pub" preshared-key "$private/psk" endpoint '[2001:db8:2::2]:51820' allowed-ips 192.0.2.2/32,10.80.0.1/32
ready >"$EV/resumed.json"
exchange dns-only-resumed tcp 10.80.0.2 30088 pass
jexec "$edge" pfctl -sr >"$EV/before-stop.pf"; client stop >/dev/null; refresh
test -z "$(jexec "$edge" ifconfig -l | tr ' ' '\n' | grep '^tun_wg0$' || true)"
jexec "$edge" pfctl -sr >"$EV/after-stop.pf"; cmp "$EV/before-stop.pf" "$EV/after-stop.pf"
resolver stop >/dev/null
kill -INT "$tap_pid"; wait "$tap_pid"
echo hostname-resolution-packet-lifecycle-ok >>"$EV/steps.txt"
