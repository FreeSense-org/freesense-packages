#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run in a disposable FreeBSD VNET-capable lab with the WireGuard and epair drivers loaded.
set -eu
system=$(realpath "$1")
fixture=$(realpath "$(dirname "$0")/fleet-overlay.php")
umask 077
work=$(mktemp -d /tmp/fs-fleet-overlay.XXXXXXXX)
suffix=${work##*.}
controller=fsfleet_c_$suffix
node=fsfleet_n_$suffix
pair=''
jails=''
finish() {
	rc=$?
	trap - EXIT HUP INT TERM
	for owned in $jails; do jail -f /dev/null -r "$owned" || rc=1; done
	if [ -n "$pair" ] && ifconfig "$pair" >/dev/null 2>&1; then
		ifconfig "$pair" | grep -Fq "description: $controller" && ifconfig "$pair" destroy || rc=1
	fi
	find "$work" -depth -delete
	exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP TERM INT
php "$fixture" "$system" "$work" keys
for name in "$controller" "$node"; do
	jail -f /dev/null -c name="$name" host.hostname="$name" path=/ persist vnet
	jails="$name $jails"
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
	jexec "$name" sysctl net.inet6.ip6.dad_count=0 >/dev/null
done
pair=$(ifconfig epair create)
other=${pair%a}b
ifconfig "$pair" description "$controller"
ifconfig "$pair" vnet "$controller"
ifconfig "$other" vnet "$node"
jexec "$controller" ifconfig "$pair" inet 192.0.2.1/24 up
jexec "$node" ifconfig "$other" inet 192.0.2.2/24 up
ctl() { jexec "$controller" /usr/local/bin/php "$fixture" "$system" "$work" "$1"; }
client() { jexec "$node" /usr/local/bin/php "$fixture" "$system" "$work" "$1"; }
send_packet() { jexec "$node" /sbin/ping -6 -c 1 -t 3 fd11:2233:4455:6677::1 >/dev/null; }
ctl controller
client node
send_packet
ctl extra
ctl controller
send_packet
test "$(jexec "$controller" wg show wgfctl0 peers | wc -l | tr -d ' ')" = 1
# A newly colliding host route must not remove service for the previously admitted peer.
jexec "$controller" route -n add -inet6 -host fd11:2233:4455:6677::11 -interface "$pair" >/dev/null
if ctl extra >/dev/null 2>&1; then echo 'Conflicting route was accepted'; exit 1; fi
send_packet
ctl stop-controller
client stop-node
if jexec "$controller" ifconfig wgfctl0 >/dev/null 2>&1; then exit 1; fi
if jexec "$node" ifconfig wgfleet0 >/dev/null 2>&1; then exit 1; fi
jexec "$controller" route -n get -inet6 fd11:2233:4455:6677::11 | grep -Fq "interface: $pair"
echo 'Fleet VNET handshakes, IPv6 packets, peer removal, additive rollback and scoped cleanup passed.'

# Two isolated members advertise the same synthetic VIP on their private epair.
kldstat -m carp >/dev/null 2>&1 || kldload carp
carp_fixture=$(realpath "$(dirname "$0")/fleet-carp.php")
member_role() { jexec "$1" /usr/local/bin/php "$carp_fixture" "$system" "$2"; }
test "$(member_role "$node" "$other")" = missing
jexec "$controller" ifconfig "$pair" vhid 7 advskew 0 advbase 1 pass fixture
jexec "$controller" ifconfig "$pair" inet 192.0.2.250/24 alias vhid 7
jexec "$node" ifconfig "$other" vhid 7 advskew 100 advbase 1 pass fixture
jexec "$node" ifconfig "$other" inet 192.0.2.250/24 alias vhid 7
i=0
while [ "$i" -lt 12 ]; do
	left=$(member_role "$controller" "$pair")
	right=$(member_role "$node" "$other")
	case "$left/$right" in MASTER/BACKUP|BACKUP/MASTER) break;; esac
	i=$((i + 1))
	sleep 1
done
case "$left/$right" in
	MASTER/BACKUP|BACKUP/MASTER) echo 'Fleet observed complementary live CARP roles for the same VIP and VHID in two FreeBSD VNETs.';;
	*) echo "Fleet CARP status did not converge ($left/$right)."; jexec "$controller" ifconfig "$pair" | grep -E 'inet |carp:'; exit 1;;
esac
