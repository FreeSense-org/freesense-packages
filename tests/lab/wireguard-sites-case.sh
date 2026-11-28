#!/bin/sh
# shellcheck disable=SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run behind the peer so every application packet crosses a separate routed site link.
site="fswan_${suffix}_site"
jail -f /dev/null -c name="$site" path=/ host.hostname="$site" persist vnet allow.raw_sockets
created="$site $created"
sitepair=$(ifconfig epair create)
if ! ifconfig "$sitepair" description "$edge"; then ifconfig "$sitepair" destroy; exit 1; fi
extra_pairs="$sitepair $extra_pairs"
siteend=${sitepair%a}b
ifconfig "$sitepair" vnet "$peer"
ifconfig "$siteend" vnet "$site"
jexec "$site" ifconfig lo0 inet 127.0.0.1/8 up
jexec "$peer" ifconfig "$sitepair" inet 10.201.0.1/24 up
jexec "$peer" ifconfig "$sitepair" inet6 -ifdisabled
jexec "$peer" ifconfig "$sitepair" inet6 fd12:71::1/64 alias
jexec "$site" ifconfig "$siteend" inet 10.201.0.7/24 up
jexec "$site" ifconfig "$siteend" inet6 -ifdisabled
jexec "$site" ifconfig "$siteend" inet6 fd12:71::7/64 alias
jexec "$peer" sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null
jexec "$site" route add -net 192.0.2.0/24 10.201.0.1 >/dev/null
jexec "$site" route add -inet6 -net 2001:db8:1::/64 fd12:71::1 >/dev/null
jexec "$lan" route add -net 10.201.0.0/24 192.0.2.1 >/dev/null
jexec "$lan" route add -inet6 -net fd12:71::/64 2001:db8:1::1 >/dev/null
routes() { edgecmd /usr/local/sbin/freesense-static-routes "$@"; }
rrev() { routes list | field revision; }
gateway() {
	printf '{"enabled":true,"name":"%s","role":"%s","address":"%s"}' "$1" "$2" "$3" | routes save-gateway "$(rrev)" | field id
}
route() {
	printf '{"enabled":true,"destination":"%s","gateway":"%s"}' "$1" "$2" | routes save-route "$(rrev)" >/dev/null
}
ip4=$(gateway SiteFour opt1 10.80.0.2); ip6=$(gateway SiteSix opt1 fd12:40::2)
underlay=$(gateway RegularWan wan 198.51.100.1)
routes apply "$(rrev)" gateways >/dev/null
route 10.201.0.0/24 "$ip4"; route fd12:71::/64 "$ip6"; route 10.212.0.0/24 "$underlay"
wanted=$(config sites)
if client apply "$wanted" >"$EV/site-draft-refusal.txt" 2>&1; then fail 'Draft-only site routes were accepted'; fi
grep -Fq 'Approve an exact System static route' "$EV/site-draft-refusal.txt"
transit=$(config transit); client apply "$transit" >/dev/null
test "$(config sites)" = "$wanted"
routes apply "$(rrev)" routes >"$EV/site-routes.json"
if client apply "$wanted" >"$EV/site-opt-refusal.txt" 2>&1; then fail 'A site without its OPT grant was accepted'; fi
grep -Fq 'confirmed OPT policy' "$EV/site-opt-refusal.txt"
config site-rules >/dev/null
sitepolicy=$(firewall check | field candidate_sha256)
firewall apply "$sitepolicy" >/dev/null
client apply "$wanted" >/dev/null
remote6
exchange branch-site-tcp tcp 10.201.0.7 30088 pass
exchange branch-site-udp6 udp fd12:71::7 30088 pass
exchange branch-site-other-port udp 10.201.0.7 30089 deny
exchange branch-site-other-port6 udp fd12:71::7 30089 deny
jexec "$edge" route -n add -net 10.201.0.128/25 198.51.100.1 >/dev/null
if client apply "$wanted" >"$EV/site-conflict.txt" 2>&1; then fail 'A more-specific foreign route was accepted'; fi
grep -Fq 'more-specific native route' "$EV/site-conflict.txt"
jexec "$edge" route -n get 10.201.0.130 | grep -F "198.51.100.1" >"$EV/site-foreign-preserved.txt"
test -z "$(jexec "$edge" wg show tun_wg0 peers)"
exchange branch-peer-withdrawn udp fd12:71::7 30088 deny
jexec "$edge" route -n delete -net 10.201.0.128/25 198.51.100.1 >/dev/null
client apply "$wanted" >/dev/null
remote6
exchange branch-repaired tcp fd12:71::7 30088 pass
# Verify FreeBSD's actual receive sockets. The wg control plane may retain identity and port on a down interface.
listeners() { jexec "$edge" netstat -anW -p udp | awk '$1 ~ /^udp/ && $4 ~ /[.:]51820$/'; }
socket_owners() { jexec "$edge" sockstat -46l -P udp -p 51820 | awk 'NR>1 && $(NF-1) ~ /[.:]51820$/'; }
listeners >"$EV/site-live-pcb.txt"; test -s "$EV/site-live-pcb.txt"
socket_owners >"$EV/site-live-sockets.txt"
# A disabled last peer and stopped tunnel retain its assigned inactive interface while System owns site routes.
disabled=$(config disable); client apply "$disabled" >"$EV/site-disabled-apply.json"
ready >"$EV/site-disabled-status.json"
key_state() { jexec "$edge" wg show tun_wg0 public-key | awk '$1=="(none)" {print "none"; exit} NF {print "present"; exit}'; }
{ echo "public=$(key_state)"; echo "peers=$(jexec "$edge" wg show tun_wg0 peers | awk 'NF{n++} END{print n+0}')"; } >"$EV/site-disabled-observed.txt"
test "$(field running <"$EV/site-disabled-status.json")" = ''
listeners >"$EV/site-disabled-pcb.txt"; test ! -s "$EV/site-disabled-pcb.txt"
socket_owners >"$EV/site-disabled-sockets.txt"; test ! -s "$EV/site-disabled-sockets.txt"
jexec "$edge" ifconfig tun_wg0 | head -1 >"$EV/site-disabled-flags.txt"
if grep -q '<UP,' "$EV/site-disabled-flags.txt"; then fail 'Retained interface is up'; fi
remote6
jexec "$peer" tcpdump -n -p -i "$other" --immediate-mode -U -w "$EV/site-disabled-wire.pcap" 'ip6 and udp and port 51820' >"$EV/site-disabled-tap.txt" 2>&1 &
closedtap=$!
for _ in $(jot 25); do grep -q 'listening on' "$EV/site-disabled-tap.txt" && break; sleep .1; done
grep -q 'listening on' "$EV/site-disabled-tap.txt"
jexec "$edge" route -n get 10.201.0.7 | grep -F 'tun_wg0' >"$EV/site-disabled-route.txt"
exchange site-disabled-udp udp fd12:71::7 30088 deny
kill -INT "$closedtap"; wait "$closedtap"
test -n "$(tcpdump -nr "$EV/site-disabled-wire.pcap" 'udp dst port 51820' 2>/dev/null)"
test -z "$(tcpdump -nr "$EV/site-disabled-wire.pcap" 'udp src port 51820' 2>/dev/null)"
test "$(config enable)" = "$wanted"; client apply "$wanted" >/dev/null; remote6
exchange site-enabled-udp udp fd12:71::7 30088 pass
client stop >/dev/null
test -z "$(listeners)"; test -z "$(jexec "$edge" wg show tun_wg0 peers)"
# Simulate cold loss of the owned clone. The System owner can restore its unrelated physical route while the tunnel is absent.
jexec "$edge" ifconfig tun_wg0 destroy
jexec "$edge" route delete -net 10.212.0.0/24 198.51.100.1 >/dev/null
routes start >/dev/null
jexec "$edge" route -n get 10.212.0.7 | grep -F '198.51.100.1' >"$EV/site-offline-independent.txt"
jexec "$edge" ifconfig wg create name tun_wg0 description foreign-site-fixture >/dev/null
jexec "$edge" ifconfig tun_wg0 inet 10.80.0.1/24 up
routes start >/dev/null
if jexec "$edge" netstat -rn -f inet | grep -q '10.201.0.0/24'; then fail 'System installed a site route onto an unowned clone'; fi
jexec "$edge" ifconfig tun_wg0 | grep 'description: foreign-site-fixture' >"$EV/site-foreign-clone.txt"
jexec "$edge" ifconfig tun_wg0 destroy
client prepare >/dev/null
jexec "$edge" route delete -net 10.212.0.0/24 198.51.100.1 >/dev/null
client start >/dev/null; remote6
jexec "$edge" netstat -nr -f inet >"$EV/site-kernel4.txt"
jexec "$edge" netstat -nr -f inet6 >"$EV/site-kernel6.txt"
if grep -q '10.212.0.0/24' "$EV/site-kernel4.txt"; then fail 'Package restored an unrelated physical route'; fi
exchange branch-cold-replay-tcp tcp 10.201.0.7 30088 pass
exchange branch-cold-replay-udp6 udp fd12:71::7 30088 pass
ready >"$EV/site-restart.json"
routes start >/dev/null
jexec "$edge" route -n get 10.212.0.7 | grep -F '198.51.100.1' >"$EV/site-independent-route.txt"
test "$(firewall status | field active_sha256)" = "$sitepolicy"
jexec "$edge" pfctl -vvsr >"$EV/site-filter.txt"
test -z "$(jexec "$edge" pfctl -q -sn)"
kill -INT "$v6tap"; wait "$v6tap"
echo dual-stack-independent-site-routes-and-assigned-opt-packets-ok >>"$EV/steps.txt"
