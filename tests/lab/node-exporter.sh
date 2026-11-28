#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Use an extracted, verified upstream FreeBSD binary, accessible to nobody.
set -eu
[ "$#" = 2 ] && [ "$1" = --vnet-lab ] && [ -x "$2" ] && [ "$(uname -s)" = FreeBSD ] &&
	[ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
binary=$(realpath "$2")
testfile=$(realpath "$(dirname "$0")/../NodeExporterTest.php")
private=$(mktemp -d /tmp/fs-exporter-vnet.XXXXXXXX)
jailname=fsne_${private##*.}
owned=''
cleanup() {
	rc=$?
	trap - EXIT HUP INT TERM
	if [ -n "$owned" ]; then jail -f /dev/null -r "$jailname" || rc=1; fi
	rmdir "$private" || rc=1
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
jail -f /dev/null -c name="$jailname" host.hostname="$jailname" path=/ persist vnet
owned=yes
jexec "$jailname" ifconfig lo0 inet 127.0.0.1/8 up
jexec "$jailname" /usr/local/bin/php "$testfile" --native "$binary"
