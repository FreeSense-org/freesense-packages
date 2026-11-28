#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run on an otherwise unused, volatile FreeBSD test guest with a real QGA port.
# Let the hypervisor controller send the two expected replies on this console.
set -eu
[ "$#" = 2 ] && [ "$1" = --disposable-qemu ] || exit 64
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || exit 69
geom disk list vtbd0 | grep -Fq 'ident: FS12-QGA-SNAPSHOT' || exit 69
port=$2
channel=/dev/vtcon/org.qemu.guest_agent.0
rc=/usr/local/etc/rc.d/qemu-guest-agent
entry=/usr/local/$(cat "$port/pkg-plist")
operator=/etc/rc.conf
[ -c "$channel" ] && [ -x "$rc" ] && [ ! -e "$entry" ]
if "$rc" onestatus >/dev/null 2>&1 || sysrc -f "$operator" -n qemu_guest_agent_enable >/dev/null 2>&1; then
    echo 'The fixture requires an unconfigured, stopped guest agent.' >&2
    exit 69
fi
work=$(mktemp -d /tmp/freesense-qga.XXXXXXXX)
cleanup() {
    rm -f "$entry"
    sysrc -f "$operator" -x qemu_guest_agent_enable >/dev/null 2>&1 || true
    if "$rc" onestatus >/dev/null 2>&1; then "$rc" onestop; fi
    rm -f "$work"/freesense.conf "$work"/pkg-pre-install "$work"/pkg-post-install "$work"/pkg-post-deinstall
    rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for path in freesense.conf pkg-pre-install pkg-post-install pkg-post-deinstall; do
    sed -e 's|%%LOCALBASE%%|/usr/local|g' -e 's|%%PREFIX%%|/usr/local|g' \
        -e "s|%%GUEST_CHANNEL%%|$channel|g" "$port/files/$path.in" >"$work/$path"
done
install_fragment() {
    sh "$work/pkg-pre-install"
    install -d -m 0755 "$(dirname "$entry")"
    install -m 0644 "$work/freesense.conf" "$entry"
    sh "$work/pkg-post-install"
}
wait_agent() {
    for _ in $(jot 12); do "$rc" onestatus >/dev/null 2>&1 && return; sleep 1; done
    return 1
}
install_fragment
wait_agent
process=$(cat /var/run/qemu-ga.pid)
test "$(ps -p "$process" -o comm=)" = qemu-ga
echo 'Verified native service process and host channel.'
install_fragment
test "$(cat /var/run/qemu-ga.pid)" = "$process"
echo '[QGA-CONTROL] ready for ping'
read -r answer
[ "$answer" = first-ok ]
rm "$entry"
sh "$work/pkg-post-deinstall"
if "$rc" onestatus >/dev/null 2>&1; then exit 1; fi
sh "$work/pkg-post-deinstall"
echo 'Wrapper removal stopped the running agent and repeated removal succeeded.'
sysrc -f "$operator" qemu_guest_agent_enable=NO >/dev/null
install_fragment
if "$rc" onestatus >/dev/null 2>&1; then exit 1; fi
sysrc -f "$operator" qemu_guest_agent_enable=YES >/dev/null
sh "$work/pkg-post-install"
wait_agent
rm "$entry"
sh "$work/pkg-post-deinstall"
"$rc" onestatus
echo '[QGA-CONTROL] independent control'
read -r answer
[ "$answer" = second-ok ]
"$rc" stop
if "$rc" onestatus >/dev/null 2>&1; then exit 1; fi
echo '[QGA-CONTROL] PASS native lifecycle'
