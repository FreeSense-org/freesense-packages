#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run on a disposable installed 2.0 lab appliance with the controller package, jail, jexec, pf and if_wg.
set -eu
[ "$#" = 1 ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
ha=0
case "$1" in --private-vnet) managed=0;; --private-vnet-managed) managed=1;; --private-vnet-ha) managed=0; ha=1;; *) exit 64;; esac
[ -x /usr/local/sbin/freesense-fleet-controller ] && [ -x /usr/local/libexec/freesense-fleet-callback ] || exit 64
fixture=$(realpath "$(dirname "$0")/fleet-monitor.php")
umask 077
work=$(mktemp -d /tmp/fs-fleet-monitor.XXXXXXXX)
suffix=${work##*.}
controller=fsfleet_c_$suffix
node=fsfleet_n_$suffix
standby=fsfleet_b_$suffix
jails='' mounts='' pair='' bridge='' links=''
finish() {
	rc=$?
	trap - EXIT HUP INT TERM
	for owned in $jails; do jail -f /dev/null -r "$owned" || rc=1; done
	for owned in $bridge $links; do
		if ifconfig "$owned" >/dev/null 2>&1; then
			ifconfig "$owned" | grep -Fq "description: $controller" && ifconfig "$owned" destroy || rc=1
		fi
	done
	if [ -n "$pair" ] && ifconfig "$pair" >/dev/null 2>&1; then
		ifconfig "$pair" | grep -Fq "description: $controller" && ifconfig "$pair" destroy || rc=1
	fi
	for point in $mounts; do umount "$point" || { echo "Unmount failed: $point"; exit 1; }; done
	case "$work" in /tmp/fs-fleet-monitor.????????) find "$work" -depth -delete;; *) rc=1;; esac
	exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP TERM INT
members="$controller $node"
if [ "$ha" = 1 ]; then members="$members $standby"; fi
for name in $members; do
	root="$work/$name"
	mkdir "$root"
	chmod 0755 "$root"
	for point in bin sbin lib libexec usr; do
		mkdir "$root/$point"
		mount -t nullfs -o ro "/$point" "$root/$point"
		mounts="$root/$point $mounts"
	done
	for point in usr/local/FreeSense usr/local/sbin usr/local/libexec; do
		mount -t nullfs -o ro "/$point" "$root/$point"
		mounts="$root/$point $mounts"
	done
	mkdir -p "$root/etc" "$root/dev" "$root/cfg/system" "$root/var/run" "$root/var/empty" "$root/var/tmp" "$root/tmp"
	for file in group passwd pwd.db login.conf protocols services hosts nsswitch.conf pf.os; do
		if [ -f "/etc/$file" ]; then cp "/etc/$file" "$root/etc/"; fi
	done
	if [ "$managed" = 1 ] && [ "$name" = "$node" ]; then
		mkdir -p "$root/home" "$root/etc/ssh" "$root/etc/pam.d" "$root/var/log" "$root/var/mail"
		# Construct locked synthetic accounts from public fields; the host password database never enters the jail.
		awk -F: 'BEGIN{OFS=":"} NF==7 {print $1,"*",$3,$4,"",0,0,$5,$6,$7}' /etc/passwd > "$root/etc/fixture.master"
		pwd_mkdb -p -d "$root/etc" "$root/etc/fixture.master"
	fi
	chmod 0755 "$root/etc"
	mkdir -p "$root/etc/ssl"
	if [ -f /etc/ssl/openssl.cnf ]; then cp /etc/ssl/openssl.cnf "$root/etc/ssl/"; fi
	touch "$root/etc/resolv.conf"
	chmod 0755 "$root/var" "$root/var/run" "$root/var/empty"
	chmod 1777 "$root/var/tmp" "$root/tmp"
	cp /var/run/ld-elf.so.hints "$root/var/run/"
	cp "$fixture" "$root/fixture.php"
	mount -t devfs devfs "$root/dev"
	mounts="$root/dev $mounts"
	jail -f /dev/null -c name="$name" host.hostname="$name" path="$root" persist vnet
	jails="$name $jails"
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
	jexec "$name" sysctl net.inet6.ip6.dad_count=0 >/dev/null
done
if [ "$ha" = 1 ]; then
	# shellcheck source=/dev/null
	. "$(dirname "$fixture")/fleet-ha-enrolled.sh"
	exit 0
fi
pair=$(ifconfig epair create)
other=${pair%a}b
ifconfig "$pair" description "$controller"
ifconfig "$pair" vnet "$controller"
ifconfig "$other" vnet "$node"
jexec "$controller" ifconfig "$pair" inet 192.0.2.1/24 up
jexec "$node" ifconfig "$other" inet 192.0.2.2/24 up
c() { jexec "$controller" env -u PHPRC -u PHP_INI_SCAN_DIR PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin FREESENSE_CONFIG_DIR=/cfg/system "$@"; }
n() { jexec "$node" env -u PHPRC -u PHP_INI_SCAN_DIR PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin FREESENSE_CONFIG_DIR=/cfg/system "$@"; }
# shellcheck disable=SC2016 # literal PHP
field() { php -r '$x=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);echo $x[$argv[1]];' "$1"; }
c php /fixture.php configure "$pair" 192.0.2.1
n php /fixture.php configure "$other" 192.0.2.2
c freesense-fleet-controller configure 192.0.2.2 8443 51830 >/dev/null
digest=$(c freesense-firewall check | field candidate_sha256); c freesense-firewall apply "$digest" >/dev/null
c freesense-fleet-controller start >/dev/null
if [ "$managed" = 1 ]; then
	seed=$(c freesense-fleet-controller managed-for 192.0.2.2 unattended lab 1 '' fleet-qa | field seed)
else
	seed=$(c freesense-fleet-controller factory automatic lab 1 '' fleet-qa | field seed)
fi
case "$seed" in /cfg/fleet-controller/*) cp "$work/$controller$seed" "$work/$node/cfg/synthetic-seed";; *) exit 1;; esac
n php /fixture.php stage
if [ "$managed" = 1 ]; then
	n freesense-fleet request-managed >/dev/null
	n freesense-fleet compare | c php /fixture.php approve
	n freesense-fleet resume >/dev/null
else
	n freesense-fleet automatic
	n freesense-fleet automatic
fi
test "$(n freesense-fleet status | field state)" = enrolled
c ifconfig wgfctl0 destroy
c freesense-fleet-controller watch >/dev/null
test "$(c wg show wgfctl0 peers | wc -l | tr -d ' ')" = 1
n freesense-fleet prepare
digest=$(n freesense-firewall check | field candidate_sha256); n freesense-firewall apply "$digest" >/dev/null
n freesense-fleet transport
n freesense-fleet catalog
n freesense-fleet health
c freesense-fleet-controller poll >/dev/null
c php /fixture.php online
c php /fixture.php versions
n php /fixture.php measured | c php /fixture.php health
c php /fixture.php credentials
if [ "$managed" = 1 ]; then
	c php /fixture.php users inspect Refused
	n freesense-fleet users-enable >/dev/null
	n freesense-fleet backup-enable >/dev/null
	revision=$(n freesense-fleet change-status | field revision)
	echo 'Local recovery exercise' | n freesense-fleet pause-changes 1 "$revision" >/dev/null
	c php /fixture.php pause
	revision=$(n freesense-fleet change-status | field revision)
	n freesense-fleet resume-changes "$revision" >/dev/null
	n freesense-fleet backup-disable >/dev/null
	c php /fixture.php users create Unclaimed
	n pw usershow fleet-user-probe >/dev/null
	c php /fixture.php users disable Different
	c php /fixture.php users disable-check Different
	n freesense-fleet users-release fleet-user-probe >/dev/null
	c php /fixture.php users inspect 'Ownership conflict'
	n freesense-fleet users-disable >/dev/null
	c php /fixture.php users inspect Refused
	echo 'Managed Fleet account create, disable, local release and consent withdrawal passed.'
	c php /fixture.php fallback
	c php /fixture.php sync
	c php /fixture.php time-sync
	n php /fixture.php verify-time
	n php /fixture.php verify-dns
	c php /fixture.php backup 403
	n freesense-fleet backup-enable >/dev/null
	c php /fixture.php backup 200
	c php /fixture.php policy
	c php /fixture.php queue
	test "$(c freesense-fleet-controller schedules | field processed)" = 3
	c php /fixture.php completed
	n freesense-fleet backup-disable >/dev/null
	c php /fixture.php backup 403
	echo 'Managed configuration export required current consent, passed integrity checks and stopped immediately at withdrawal.'
	n freesense-fleet time-release >/dev/null
	n freesense-fleet dns-release >/dev/null
	echo 'Managed-role preview, remote apply, confirmed drift readback and local DNS release passed.'
fi
n freesense-fleet network-configure direct 192.0.2.2 192.0.2.1 monitor >/dev/null
digest=$(n freesense-firewall check | field candidate_sha256); n freesense-firewall apply "$digest" >/dev/null
n freesense-fleet network-reconcile
c php /fixture.php direct
c php /fixture.php credentials
n freesense-fleet network-disable >/dev/null
echo 'Fleet authenticated the enrolled callback over direct TLS with WireGuard polling disabled.'
n freesense-fleet leave >/dev/null
n test ! -f /cfg/fleet/change-pause.json
if n ifconfig wgfleet0 >/dev/null 2>&1; then exit 1; fi
c freesense-fleet-controller suspend >/dev/null
c freesense-fleet-controller watch >/dev/null
test "$(c freesense-fleet-controller status | field listener)" = Listening
c pfctl -d >/dev/null
if c freesense-fleet-controller watch >/dev/null 2>&1; then exit 1; fi
if c ifconfig wgfctl0 >/dev/null 2>&1; then exit 1; fi
c pfctl -e >/dev/null
c freesense-fleet-controller watch >/dev/null
test "$(c freesense-fleet-controller status | field listener)" = Listening
c freesense-fleet-controller configure 192.0.2.2 8445 51830 >/dev/null
c freesense-fleet-controller configure 192.0.2.2 8443 51830 >/dev/null
c freesense-fleet-controller watch >/dev/null
test "$(c freesense-fleet-controller status | field listener)" = Stopped
c freesense-fleet-controller start >/dev/null
c freesense-fleet-controller stop >/dev/null
c freesense-fleet-controller watch >/dev/null
if c ifconfig wgfctl0 >/dev/null 2>&1; then exit 1; fi
test "$(c freesense-fleet-controller status | field listener)" = Stopped
c freesense-fleet-controller start >/dev/null
c php /fixture.php retire
test -z "$(c wg show wgfctl0 peers)"
c freesense-fleet-controller disable >/dev/null
c freesense-fleet-controller watch >/dev/null
test "$(c freesense-fleet-controller status | field listener)" = Stopped
echo 'Fleet recovered its approved controller device and listener, retired its enrolled peer and respected explicit stop and disable.'
echo 'Fleet Factory enrollment, confirmed policies, enrolled HTTPS heartbeat, credential refusal and member retirement passed.'
