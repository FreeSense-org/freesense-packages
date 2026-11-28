#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
set -eu

validator=www/adguardhome-bin/files/check-abi.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

header() {
	# EI_CLASS, EI_OSABI and e_machine differ between the rejection cases.
	printf '\177ELF%b\001\001%b\000\000\000\000\000\000\000\000\002\000%b\000' "$1" "$2" "$3"
}

reject() {
	if sh "$validator" "$@" > "$work/stdout" 2> "$work/stderr"; then
		echo 'Unexpected acceptance of an incompatible executable.' >&2
		exit 1
	fi
	test ! -s "$work/stdout" && test -s "$work/stderr"
}

header '\002' '\011' '\076' > "$work/amd64"
header '\002' '\011' '\267' > "$work/arm64"
sh "$validator" amd64 "$work/amd64"
sh "$validator" aarch64 "$work/arm64"
reject amd64 "$work/arm64"
reject aarch64 "$work/amd64"
reject riscv64 "$work/amd64"
reject amd64 "$work/absent"
reject amd64 "$work"
ln -s "$work/amd64" "$work/link"
reject amd64 "$work/link"
printf 'ELF' > "$work/short"
reject amd64 "$work/short"
header '\001' '\011' '\076' > "$work/32bit"
reject amd64 "$work/32bit"
header '\002' '\003' '\076' > "$work/linux"
reject amd64 "$work/linux"
