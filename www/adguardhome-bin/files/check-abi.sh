#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
set -eu

refuse() {
	echo 'Expected an upstream FreeBSD ELF64 executable for the selected port architecture.' >&2
	exit 1
}

[ "$#" -eq 2 ] && [ -f "$2" ] && [ ! -L "$2" ] || refuse
case "$1" in
amd64) machine=3e00 ;;
aarch64) machine=b700 ;;
*) refuse ;;
esac

# The first 20 ELF bytes cover identity, file type and target machine.
# Match ELF64, little-endian, version 1, FreeBSD ABI and ET_EXEC.
header=$(od -An -v -N 20 -t x1 "$2" | tr -d '[:space:]')
case "$header" in
7f454c4602010109????????????????0200"$machine") ;;
*) refuse ;;
esac
