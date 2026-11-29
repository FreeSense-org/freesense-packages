#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise the actual substituted package hooks and rc fragment without a daemon.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
port=emulators/FreeSense-pkg-Qemu-Guest-Agent
rc="$root/etc/rc.d/qemu-guest-agent"
fragment="$root/$(head -n 1 "$port/pkg-plist")"
channel="$root/channel"
mkdir -p "$(dirname "$rc")" "$(dirname "$fragment")"
export QEMU_TEST_ROOT="$root"

render() {
	sed -e "s|%%LOCALBASE%%|$root|g" -e "s|%%GUEST_CHANNEL%%|$channel|g" "$port/files/$1.in" > "$2"
}
install_fragment() {
	render freesense.conf "$fragment"
	chmod 0644 "$fragment"
}
post_install() { sh "$root/post-install"; }
post_remove() { sh "$root/post-remove"; }

render pkg-post-install "$root/post-install"
render pkg-post-deinstall "$root/post-remove"
install_fragment
target="$root/offline"
mkdir -p "$target/usr/local/sbin" "$target/usr/local/etc/rc.conf.d/qemu_guest_agent"
sed -e 's|%%LOCALBASE%%|/usr/local|g' -e 's|%%PREFIX%%|/usr/local|g' "$port/files/pkg-pre-install.in" > "$root/pre-install"
PKG_ROOTDIR="$target" sh "$root/pre-install"
touch "$target/usr/local/sbin/freesense-cloud-init"
chmod 0755 "$target/usr/local/sbin/freesense-cloud-init"
if PKG_ROOTDIR="$target" sh "$root/pre-install" 2>"$root/cloud-message"; then
	echo 'New wrapper accepted on a cloud image' >&2
	exit 1
fi
grep -q 'cloud image' "$root/cloud-message"
cp "$fragment" "$target/usr/local/etc/rc.conf.d/qemu_guest_agent/50-freesense.conf"
PKG_ROOTDIR="$target" sh "$root/pre-install"
PKG_ROOTDIR="$root/offline" post_install
PKG_ROOTDIR="$root/offline" post_remove
if post_install 2>/dev/null; then echo 'Missing dependency accepted' >&2; exit 1; fi

cat > "$rc" <<'MOCK'
#!/bin/sh
set -eu
if [ -f "$QEMU_TEST_ROOT/operator" ]; then
	qemu_guest_agent_enable=$(cat "$QEMU_TEST_ROOT/operator")
fi
config="$QEMU_TEST_ROOT/etc/rc.conf.d/qemu_guest_agent/50-freesense.conf"
if [ -f "$config" ]; then
	# shellcheck disable=SC1090
	. "$config"
fi
echo "$1" >> "$QEMU_TEST_ROOT/events"
case "$1" in
	enabled) [ "${qemu_guest_agent_enable:-NO}" = YES ] ;;
	onestatus) [ -f "$QEMU_TEST_ROOT/running" ] ;;
	start) [ ! -f "$QEMU_TEST_ROOT/fail-start" ] || exit 42; touch "$QEMU_TEST_ROOT/running" ;;
	onestop) rm -f "$QEMU_TEST_ROOT/running" ;;
	*) exit 64 ;;
esac
MOCK
chmod 0755 "$rc"
post_install > "$root/message"
grep -q 'Waiting for the host virtio serial channel' "$root/message"
test ! -e "$root/events"
touch "$channel"
post_install >/dev/null
test ! -e "$root/events"
rm "$channel"
ln -s /dev/null "$channel"

# FreeBSD resolves character-special devfs paths. /dev/null substitutes only for the test endpoint.
(
	unset qemu_guest_agent_enable qemu_guest_agent_flags
	# shellcheck disable=SC1090
	. "$fragment"
	test "$qemu_guest_agent_enable" = YES
	test "$qemu_guest_agent_flags" = "-d -m virtio-serial -p $channel"
)
(
	qemu_guest_agent_enable=NO
	qemu_guest_agent_flags=-d
	# shellcheck disable=SC1090
	. "$fragment"
	test "$qemu_guest_agent_enable" = NO && test "$qemu_guest_agent_flags" = -d
)
echo NO > "$root/operator"
post_install
test ! -f "$root/running"
rm "$root/operator"
touch "$root/fail-start"
if post_install; then echo 'Start failure was hidden' >&2; exit 1; else test "$?" = 42; fi
rm "$root/fail-start"
: > "$root/events"
post_install
post_install
test "$(grep -cx start "$root/events")" = 1
test -f "$root/running"

# pkg removes the manifest entry before its post-deinstall hook. A separate
# administrator setting survives removal of the wrapper.
rm "$fragment"
PKG_ROOTDIR="$root/offline" post_remove
test -f "$root/running"
echo YES > "$root/operator"
post_remove
test -f "$root/running" && test "$(cat "$root/operator")" = YES
rm "$root/operator"
post_remove
post_remove
test ! -f "$root/running"
test "$(grep -cx onestop "$root/events")" = 1
printf '%s\n' 'Guest agent lifecycle, rc defaults and alternate-root checks passed.'
