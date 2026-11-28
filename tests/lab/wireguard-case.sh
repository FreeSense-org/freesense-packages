#!/bin/sh
# shellcheck disable=SC1091,SC2016,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced after the native WAN fixture has provided private /cfg, /var/run, /dev and the stock kernel tools.
: "${edge:?}" "${suffix:?}" "${pair:?}" "${jroot:?}" "${peer:?}" "${other:?}" "${work:?}" "${component:?}" "${EV:?}"
[ "$edge" = "fswan_${suffix}_edge" ] && [ "$peer" = "fswan_${suffix}_peer" ] && [ "$work" = "/tmp/freesense-wan.$suffix" ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
lan=fswan_${suffix}_lan
lanpeer=${inside%a}b
ifconfig "$inside" vnet "$edge"; ifconfig "$lanpeer" vnet "$lan"
jexec "$edge" ifconfig "$inside" inet 192.0.2.1/24 up
jexec "$lan" ifconfig "$lanpeer" inet 192.0.2.2/24 up
jexec "$lan" route add -net 10.80.0.0/24 192.0.2.1 >/dev/null
jexec "$edge" ifconfig "$pair" inet 198.51.100.2/24 up
jexec "$edge" sysctl net.inet.ip.forwarding=1 >/dev/null
cat >"$jroot/cfg/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>$pair</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan></interfaces><firewall>
<rule id="11111111111111111111111111111111" enabled="true" action="pass" interface="wan" protocol="udp" source="198.51.100.1" destination="198.51.100.2" destination_port="51820"/>
<rule id="22222222222222222222222222222222" enabled="true" action="pass" interface="opt1" protocol="tcp/udp" source="10.80.0.2" destination="192.0.2.2" destination_port="30088"/>
<rule id="44444444444444444444444444444444" enabled="true" action="pass" interface="opt1" protocol="tcp/udp" source="10.80.0.4" destination="192.0.2.2" destination_port="30088"/>
</firewall></freesense>
CONFIG
edgecmd() { jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg "$@"; }
client() { edgecmd /usr/local/sbin/freesense-wireguard "$@"; }
config() { edgecmd /usr/local/bin/php /fixture/tests/lab/configure.php "$@"; }
firewall() { edgecmd /usr/local/sbin/freesense-firewall "$@"; }
ready() { client status | /usr/local/bin/php -r '$r=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR); $r["fingerprint"]=$r["publicKey"]===null?null:hash("sha256",$r["publicKey"]);unset($r["publicKey"]);foreach($r["peers"] as &$p){$p["fingerprint"]=hash("sha256",$p["publicKey"]);unset($p["publicKey"]);}echo json_encode($r),"\n";'; }
field() { /usr/local/bin/php -r '$a=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);echo $a[$argv[1]];' "$1"; }
edgecmd /usr/local/sbin/freesense-config assign-opt opt1 tun_wg0 >/dev/null
echo assignment-ok >>"$EV/steps.txt"
private="$jroot/tmp"
umask 077
/usr/bin/wg genkey >"$private/peer.key"; /usr/bin/wg pubkey <"$private/peer.key" >"$private/peer.pub"
/usr/bin/wg genkey >"$private/other.key"; /usr/bin/wg pubkey <"$private/other.key" >"$private/other.pub"
/usr/bin/wg genpsk >"$private/psk"; /usr/bin/wg genpsk >"$private/other.psk"
config tunnel >/dev/null; expected=$(config peer); pub=$(config public)
test "$(client revision | field revision)" = "$expected"
client prepare >/dev/null
test "$(jexec "$edge" wg show tun_wg0 listen-port)" = 0
test "$(jexec "$edge" wg show tun_wg0 public-key)" = '(none)'
test -z "$(jexec "$edge" wg show tun_wg0 peers)"
edgecmd /usr/local/bin/php -r 'require "/usr/local/FreeSense/autoload.php";FreeSense\Packages\WireGuard\WireGuardDevice::requirePreparedIngress();'
echo prepared-down-no-key-port-peers-ok >>"$EV/steps.txt"
if client apply "$expected" >"$EV/before-policy.txt" 2>&1; then fail 'Apply accepted an unconfirmed generation'; fi
digest=$(firewall check | field candidate_sha256)
firewall apply "$digest" >"$EV/approved.json"
test -z "$(jexec "$edge" pfctl -q -sn)"
cp "$jroot/cfg/firewall-generations.json" "$private/generation"
jexec "$edge" pfctl -sr >"$EV/confirmed.pf"
client apply "$expected" >/dev/null; ready >"$EV/active.json"
echo active-ok >>"$EV/steps.txt"
jexec "$peer" ifconfig wg create name wgtest0 >/dev/null
jexec "$peer" wg set wgtest0 private-key "$private/peer.key" listen-port 51821 peer "$pub" preshared-key "$private/psk" endpoint 198.51.100.2:51820 allowed-ips 192.0.2.2/32,10.80.0.1/32
jexec "$peer" ifconfig wgtest0 inet 10.80.0.2/24 up
jexec "$peer" ifconfig wgtest0 inet 10.80.0.3/32 alias
jexec "$peer" ifconfig wgtest0 inet 10.80.0.4/32 alias
jexec "$peer" route add -host 192.0.2.2 -iface wgtest0 >/dev/null
jexec "$peer" tcpdump -n -p -i "$other" -s 512 --immediate-mode -U -w "$EV/outside.pcap" 'udp port 51820 or tcp port 30088 or udp port 30088' >"$EV/tap.txt" 2>&1 &
tap_pid=$!
for _ in $(jot 25); do grep -q 'listening on' "$EV/tap.txt" && break; sleep .1; done
grep -q 'listening on' "$EV/tap.txt"
n=0
exchange() {
	tag=$1; proto=$2; from=$3; dest=$4; verdict=$5; n=$((n+1)); sp=$((49100+n))
	case "$from" in *:*) target=2001:db8:1::2;; *) target=192.0.2.2;; esac
	rm -f "$work/ready"
	jexec "$lan" /usr/local/bin/php "$component/tests/lab/peer.php" server "$proto" "$from" "$target" "$sp" "$tag" "$verdict" "$work/ready" "$dest" &
	pid=$!
	for _ in $(jot 20); do [ -f "$work/ready" ] && break; sleep .1; done
	test -f "$work/ready"
	client_jail="$peer"
	case "$from" in 10.201.*|fd12:71:*) client_jail="$site";; esac
	result=0; jexec "$client_jail" /usr/local/bin/php "$component/tests/lab/peer.php" client "$proto" "$from" "$target" "$sp" "$tag" "$verdict" "$work/ready" "$dest" || result=$?
	end=0; wait "$pid" || end=$?
	rm -f "$work/ready"
	echo "$tag $proto $from $dest $verdict $result/$end" >>"$EV/peer-results.txt"
	test "$result/$end" = 0/0
}
renew_session() {
	session_psk=${1:-psk}
	session_ip=${2:-10.80.0.2}
	jexec "$peer" wg set wgtest0 peer "$pub" remove
	jexec "$peer" wg set wgtest0 peer "$pub" preshared-key "$private/$session_psk" endpoint 198.51.100.2:51820 allowed-ips 192.0.2.2/32,10.80.0.1/32
	for _ in $(jot 16); do
		jexec "$peer" ping -q -c 1 -t 1 -S "$session_ip" 192.0.2.2 >/dev/null 2>&1 || true
		jexec "$peer" wg show wgtest0 latest-handshakes | awk '$2 > 0 {found=1} END {exit !found}' && return 0
	done
	fail 'The approved identity did not establish a fresh session.'
}
exchange wg-auth-tcp tcp 10.80.0.2 30088 pass
exchange wg-auth-udp udp 10.80.0.2 30088 pass
if [ -f "$component/tests/lab/wireguard-dns-case.sh" ]; then
	. "$component/tests/lab/wireguard-dns-case.sh"
	return
fi
if [ -f "$component/tests/lab/wireguard-roaming-case.sh" ]; then
	. "$component/tests/lab/wireguard-roaming-case.sh"
	return
fi
if [ -f "$component/tests/lab/wireguard-ipv6-case.sh" ]; then
	kill -INT "$tap_pid"; wait "$tap_pid"
	. "$component/tests/lab/wireguard-ipv6-case.sh"
	return
fi
ready >"$EV/handshake.json"
client apply "$expected" >/dev/null
ready >"$EV/idempotent.json"
if client apply 0000000000000000000000000000000000000000000000000000000000000000 >"$EV/stale.txt" 2>&1; then fail 'Stale WireGuard revision activated'; fi
test "$(jexec "$edge" wg show tun_wg0 public-key)" = "$pub"
exchange unrelated-port udp 10.80.0.2 30089 deny
exchange excluded-host udp 10.80.0.3 30088 deny
jexec "$peer" wg set wgtest0 private-key "$private/other.key"
exchange unapproved-identity udp 10.80.0.2 30088 deny
jexec "$peer" wg set wgtest0 private-key "$private/peer.key"
renew_session
exchange restored-identity udp 10.80.0.2 30088 pass
second=$(config second); client apply "$second" >/dev/null
ready >"$EV/two-peers.json"
jexec "$peer" wg set wgtest0 private-key "$private/other.key"; renew_session other.psk 10.80.0.4
exchange second-before-disable udp 10.80.0.4 30088 pass
ready >"$EV/other-before.json"
jexec "$lan" /usr/local/bin/php "$component/tests/lab/peer.php" server tcp 10.80.0.4 192.0.2.2 49990 established-across-disable pass "$work/ready" 30088 &
hold_server=$!
for _ in $(jot 30); do [ -f "$work/ready" ] && break; sleep .1; done
test -f "$work/ready"
jexec "$peer" /usr/local/bin/php "$component/tests/lab/peer.php" client tcp 10.80.0.4 192.0.2.2 49990 established-across-disable pass "$work/ready" 30088 &
hold_client=$!
for _ in $(jot 40); do [ "$(cat "$work/ready")" = connected ] && break; sleep .1; done
test "$(cat "$work/ready")" = connected
suspended=$(config disable); client apply "$suspended" >/dev/null
ready >"$EV/peer-disabled.json"
test "$(jexec "$edge" wg show tun_wg0 peers)" = "$(cat "$private/other.pub")"
printf resume >"$work/ready"
wait "$hold_client"; wait "$hold_server"; rm -f "$work/ready"
echo established-across-disable >>"$EV/steps.txt"
exchange retained-during-disable tcp 10.80.0.4 30088 pass
exchange retained-udp udp 10.80.0.4 30088 pass
ready >"$EV/other-after.json"
jexec "$peer" wg set wgtest0 private-key "$private/peer.key"
jexec "$peer" wg set wgtest0 peer "$pub" preshared-key "$private/psk"
exchange disabled-peer udp 10.80.0.2 30088 deny
if client apply "$second" >"$EV/stale-peer.txt" 2>&1; then fail 'Stale enabled peer generation activated'; fi
test "$(jexec "$edge" wg show tun_wg0 peers)" = "$(cat "$private/other.pub")"
resumed=$(config enable); test "$resumed" = "$second"; client apply "$resumed" >/dev/null
renew_session
exchange reenabled-peer tcp 10.80.0.2 30088 pass
ready >"$EV/peer-reenabled.json"
expected_again=$(config remove-second); test "$expected_again" = "$expected"; client apply "$expected" >/dev/null
single_off=$(config disable); client apply "$single_off" >/dev/null
test -z "$(jexec "$edge" wg show tun_wg0 peers)"
test "$(jexec "$edge" wg show tun_wg0 listen-port)" = 0
exchange all-disabled udp 10.80.0.2 30088 deny
test "$(config enable)" = "$expected"; client apply "$expected" >/dev/null
renew_session
exchange sole-peer-resumed udp 10.80.0.2 30088 pass
echo peer-disable-resume-verified >>"$EV/steps.txt"
client backup >/dev/null; test "$(stat -f '%Lp' "$jroot/cfg/wireguard-keys/backup.json")" = 600
echo private-backup-ok >>"$EV/steps.txt"
client stop >/dev/null; ! jexec "$edge" ifconfig tun_wg0 >/dev/null 2>&1 || fail 'Stop left the interface'
echo owned-stop-ok >>"$EV/steps.txt"
client prepare >/dev/null; test "$(jexec "$edge" wg show tun_wg0 listen-port)" = 0
exchange inactive-reservation udp 10.80.0.2 30088 deny
jexec "$edge" pfctl -qd; jexec "$edge" pfctl -q -F all
for _ in $(jot 50); do jexec "$edge" pfctl -si | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
test "$(firewall recover | field active_sha256)" = "$digest"
client start >/dev/null
renew_session
exchange recovered-identity tcp 10.80.0.2 30088 pass
ready >"$EV/recovered.json"
cmp "$private/generation" "$jroot/cfg/firewall-generations.json"
revision=$(config remove); client apply "$revision" >/dev/null
test "$(jexec "$edge" wg show tun_wg0 listen-port)" = 0
exchange removed-peer udp 10.80.0.2 30088 deny
client restore "$revision" >/dev/null; test "$(config public)" = "$pub"
client apply "$(config revision)" >/dev/null
renew_session
exchange restored-backup udp 10.80.0.2 30088 pass
kill -INT "$tap_pid"; wait "$tap_pid"
test -z "$(jexec "$edge" pfctl -q -sn)"
jexec "$edge" pfctl -vvsr >"$EV/final-counters.txt"
test "$(firewall status | field active_sha256)" = "$digest"
config shadow >/dev/null
closed=$(firewall check | field candidate_sha256)
test "$closed" != "$digest"
firewall apply "$closed" >/dev/null
if client apply "$(config revision)" >"$EV/shadowed.txt" 2>&1; then fail 'A shadowed listener grant activated the tunnel'; fi
test "$(firewall status | field active_sha256)" = "$closed"
! jexec "$edge" ifconfig tun_wg0 >/dev/null 2>&1 || fail 'Policy refusal left a keyed WireGuard listener'
echo confirmed-shadow-withdrawal-ok >>"$EV/steps.txt"
client stop >/dev/null
jexec "$edge" ifconfig wg create name tun_wg0 description foreign-fixture >/dev/null
if client prepare >"$EV/foreign.txt" 2>&1; then fail 'Preparation took an unowned interface'; fi
if client stop >>"$EV/foreign.txt" 2>&1; then fail 'Stop took an unowned interface'; fi
jexec "$edge" ifconfig tun_wg0 | grep -Fq 'description: foreign-fixture'
jexec "$edge" ifconfig tun_wg0 destroy
echo confirmed-pf-preserved-and-foreign-interface-preserved >>"$EV/steps.txt"
