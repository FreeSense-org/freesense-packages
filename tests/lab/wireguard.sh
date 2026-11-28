#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run in a disposable native FreeBSD amd64 VM. Supply the System source root and a new evidence directory.
set -eu
[ "$#" = 3 ] || exit 64
case "$1" in --private-vnet) ipv6=0;; --private-vnet-ipv6) ipv6=1;; --private-vnet-sites) ipv6=2;; --private-vnet-dns|--private-vnet-roaming) ipv6=0;; *) exit 64;; esac
[ "$(uname -sm)" = 'FreeBSD amd64' ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
system=$(realpath "$2")
fixtures=$(CDPATH='' cd "$(dirname "$0")" && pwd)
port="$fixtures/../../net/FreeSense-pkg-WireGuard"
[ -f "$system/tests/lab/wan-vnet.sh" ] && [ -f "$port/pkg-plist" ] && [ -x /usr/bin/wg ] || exit 64
umask 077
mkdir -m 0700 "$3"
EV=$(realpath "$3")
export EV
stage=$(mktemp -d /tmp/freesense-wg-lab.XXXXXXXX)
own_module=0
cleanup() {
	result=$?
	trap - EXIT HUP INT TERM
	if [ "$own_module" = 1 ]; then kldunload if_wg || result=1; fi
	case "$stage" in /tmp/freesense-wg-lab.????????) find "$stage" -depth -delete;; *) result=1;; esac
	exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if ! kldstat -q -m if_wg; then kldload if_wg; own_module=1; fi
mkdir -p "$stage/tests/lab"
cp -R "$system/src" "$stage/"
while IFS= read -r path; do
	target="$stage/src/usr/local/$path"
	install -d "${target%/*}"
	case "$path" in etc/rc.d/*|sbin/*) mode=0555;; *) mode=0444;; esac
	install -m "$mode" "$port/files/usr/local/$path" "$target"
done <"$port/pkg-plist"
# The shared stock-client fixture mounts a temporary root in the router and gives it two independent peers.
# Select this case in the disposable copy of the harness. The user's System checkout is read-only.
cp "$system/tests/lab/wan-vnet.sh" "$stage/tests/lab/"
cp "$fixtures/wireguard-case.sh" "$stage/tests/lab/wan-routing-case.sh"
cp "$fixtures/wireguard-settings.php" "$stage/tests/lab/configure.php"
cp "$fixtures/wireguard-peer.php" "$stage/tests/lab/peer.php"
if [ "$1" = --private-vnet-dns ] || [ "$1" = --private-vnet-roaming ] || [ "$ipv6" != 0 ]; then cp "$fixtures/wireguard-underlay6.sh" "$stage/tests/lab/"; fi
if [ "$1" = --private-vnet-dns ]; then cp "$fixtures/wireguard-dns-case.sh" "$stage/tests/lab/"; fi
if [ "$1" = --private-vnet-roaming ]; then cp "$fixtures/wireguard-roaming-case.sh" "$stage/tests/lab/"; fi
if [ "$ipv6" = 2 ]; then cp "$fixtures/wireguard-sites-case.sh" "$stage/tests/lab/"; fi
if [ "$ipv6" != 0 ]; then cp "$fixtures/wireguard-ipv6-case.sh" "$stage/tests/lab/"; fi
/bin/sh "$stage/tests/lab/wan-vnet.sh" --wan-observer
if [ "$1" = --private-vnet-dns ]; then
	grep -Fq hostname-resolution-packet-lifecycle-ok "$EV/steps.txt"
elif [ "$1" = --private-vnet-roaming ]; then
	grep -Fq 'dynamic-endpoint-admission-identity-roaming-and-fixed-restoration-ok' "$EV/steps.txt"
elif [ "$ipv6" != 0 ]; then
	/usr/local/bin/php "$fixtures/wireguard-ipv6-evidence.php" "$EV"
else
	/usr/local/bin/php "$fixtures/wireguard-evidence.php" "$EV"
fi
