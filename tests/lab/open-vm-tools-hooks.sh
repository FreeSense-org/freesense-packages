#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
set -eu

source=$(CDPATH='' cd -- "$(dirname -- "$0")/../../emulators/FreeSense-pkg-Open-VM-Tools/files" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
prefix="$scratch/local"
image="$scratch/image"
mkdir -p "$prefix/bin" "$prefix/etc/rc.d" "$image/usr/local/sbin" "$image/usr/local/share/vmware-tools"
sed 's|%%PREFIX%%|/usr/local|g' "$source/pkg-pre-install.in" > "$scratch/pre"
sed "s|%%LOCALBASE%%|$prefix|g" "$source/pkg-post-install.in" > "$scratch/post"

PKG_ROOTDIR="$image" sh "$scratch/pre"
touch "$image/usr/local/sbin/freesense-cloud-init"
chmod 0555 "$image/usr/local/sbin/freesense-cloud-init"
if PKG_ROOTDIR="$image" sh "$scratch/pre"; then
	echo 'Accepted fresh installation on an image that provides these tools.' >&2
	exit 1
fi
touch "$image/usr/local/share/vmware-tools/tools.conf.freesense.sample"
PKG_ROOTDIR="$image" sh "$scratch/pre"

cat > "$prefix/bin/vmware-checkvm" <<'EOF'
#!/bin/sh
[ "${IN_VMWARE:-0}" = 1 ]
EOF
cat > "$prefix/etc/rc.d/vmware-guestd" <<'EOF'
#!/bin/sh
printf '%s\n' "$1" >> "$SERVICE_CALLS"
case "$1" in
	enabled) [ "${GUEST_ENABLED:-0}" = 1 ] ;;
	onestatus) [ -f "$SERVICE_RUNNING" ] ;;
	start) touch "$SERVICE_RUNNING" ;;
	*) exit 2 ;;
esac
EOF
chmod 0555 "$prefix/bin/vmware-checkvm" "$prefix/etc/rc.d/vmware-guestd"
SERVICE_CALLS="$scratch/calls"
SERVICE_RUNNING="$scratch/running"
export SERVICE_CALLS SERVICE_RUNNING

PKG_ROOTDIR="$image" IN_VMWARE=1 GUEST_ENABLED=1 sh "$scratch/post"
PKG_ROOTDIR=/ IN_VMWARE=0 GUEST_ENABLED=1 sh "$scratch/post"
[ ! -e "$SERVICE_CALLS" ]
PKG_ROOTDIR=/ IN_VMWARE=1 GUEST_ENABLED=0 sh "$scratch/post"
[ "$(cat "$SERVICE_CALLS")" = enabled ]
PKG_ROOTDIR=/ IN_VMWARE=1 GUEST_ENABLED=1 sh "$scratch/post"
PKG_ROOTDIR=/ IN_VMWARE=1 GUEST_ENABLED=1 sh "$scratch/post"
[ "$(grep -c '^start$' "$SERVICE_CALLS")" = 1 ]
printf '%s\n' 'Open VM Tools hook guards and idempotent start passed.'
