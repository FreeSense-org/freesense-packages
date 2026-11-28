#!/bin/sh
# shellcheck disable=SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
for link in "$inside" "$pair"; do jexec "$edge" ifconfig "$link" inet6 -ifdisabled -accept_rtadv auto_linklocal; done
jexec "$peer" ifconfig "$other" inet6 -ifdisabled auto_linklocal
jexec "$peer" ifconfig "$other" inet6 2001:db8:2::1/64 alias
jexec "$lan" ifconfig "$lanpeer" inet6 -ifdisabled auto_linklocal
jexec "$lan" ifconfig "$lanpeer" inet6 2001:db8:1::2/64 alias
wan_gw=$(jexec "$peer" ifconfig "$other" inet6 | awk '$1=="inet6" && $2~/^fe80:/ {sub(/%.*/,"",$2); print $2; exit}')
test -n "$wan_gw"
edgecmd /usr/local/sbin/freesense-ipv6 save 2001:db8:1::1/64 2001:db8:2::2/64 "$wan_gw"
