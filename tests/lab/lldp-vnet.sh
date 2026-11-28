#!/bin/sh
# shellcheck disable=SC2016,SC2034,SC2251
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise LLDP in disconnected FreeBSD VNETs using only a verified extracted runtime.
set -eu
[ "$#" -eq 2 ] && [ "$1" = --private-lldp-lab ] && [ "$(uname -sm)" = 'FreeBSD amd64' ] && [ "$(id -u)" = 0 ]
mode=$2
case "$mode" in shape|packets|product) ;; *) exit 64;; esac
work=$(pwd -P); receipts=$work/receipts
case "$work" in /tmp/fs-lldp-test.????????) ;; *) exit 64;; esac
test -d "$receipts" && test ! -L "$receipts" && test -f "$work/lldpd.pkg"
ra=$work/router; rb=$work/peer; native=$work/native
a=fsld_a_${work##*.}; b=fsld_b_${work##*.}
ja=no; jb=no; mounts=''; ends=''
footprint() {
  { ifconfig -l; jls -n name path |sort; mount -p |awk '{print $2}'|sort; ps -axo pid,comm|awk '$2=="lldpd"||$2=="lldpcli"{print}';
    stat -f '%d:%i:%z:%m' /var/db/pkg/local.sqlite; route -n get -inet default 2>/dev/null || :; pfctl -sr 2>/dev/null || :; } | sha256 -q
}
before=$(footprint)
cleanup(){
  result=$?; trap - EXIT HUP INT TERM
  set +e
  for side in "$ra" "$rb"; do [ ! -f "$side/run.log" ] || cp "$side/run.log" "$receipts/${side##*/}.log"; done
  if [ "$jb" = yes ];then [ "$(jls -j "$b" -n path)" = "path=$rb" ] && jail -f /dev/null -r "$b" || result=1; fi
  if [ "$ja" = yes ];then [ "$(jls -j "$a" -n path)" = "path=$ra" ] && jail -f /dev/null -r "$a" || result=1; fi
  for dev in $ends; do
    if ifconfig "$dev" >if 2>/dev/null;then grep -Fq "description: $a" if && ifconfig "$dev" destroy || result=1; fi
  done
  for p in $mounts; do umount "$p" || result=1; done
  after=$(footprint)
  echo "Host interfaces, jails, routes, PF, mounts, installed package DB and LLDP processes: $before -> $after"
  [ "$after" = "$before" ] || result=1
  exit "$result"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$native/usr/local/lib" "$native/usr/local/sbin"
for archive in *.pkg; do
  tar -tf "$archive" |awk '/^\/usr\/local\/lib\/(lib[^\/]*\.so(\..*)?|perl5\/[0-9.]+\/mach\/CORE\/libperl\.so.*)$/ || /^\/usr\/local\/sbin\/lldp(d|cli|ctl)$/' >members
  tar -xf "$archive" -C "$native" -T members 2>/dev/null
done
if [ "$mode" = product ];then
  install -m 0555 product/sbin/freesense-lldp "$native/usr/local/sbin/"
  install -m 0555 product/sbin/freesense-web "$native/usr/local/sbin/"
  install -m 0555 "$(realpath /usr/local/lib/libpcre2-8.so.0)" "$native/usr/local/lib/libpcre2-8.so.0"
fi
for base in "$ra" "$rb"; do
  mkdir -p "$base/etc" "$base/var/run/lldpd" "$base/var/run/freesense-lldpd" "$base/tmp" "$base/dev" "$base/usr/local/sbin" "$base/usr/local/lib" "$base/usr/local/etc"
  chmod 0700 "$base/var/run/freesense-lldpd"; chown 949:949 "$base/var/run/lldpd"; chmod 0750 "$base/var/run/lldpd"
  for p in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share; do
    mkdir -p "$base/$p"
    mount -t nullfs -o ro "/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  for p in usr/local/lib usr/local/sbin; do
    mount -t nullfs -o ro "$native/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  mount -t devfs devfs "$base/dev"; mounts="$base/dev $mounts"
  devfs -m "$base/dev" rule -s 4 applyset
  devfs -m "$base/dev" rule apply path 'bpf*' unhide
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\n_lldpd:*:949:949::0:0:LLDP:/nonexistent:/usr/sbin/nologin\nnobody:*:65534:65534::0:0:nobody:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\n_lldpd:*:949:\nnobody:*:65534:\n' >"$base/etc/group"
  pwd_mkdb -p -d "$base/etc" "$base/etc/master.passwd"
  printf 'hosts: files\n' >"$base/etc/nsswitch.conf"; printf '127.0.0.1 localhost\n' >"$base/etc/hosts"
  cp /etc/protocols /etc/services "$base/etc"
  printf 'configure system hostname unapproved-global.invalid\nconfigure system interface pattern *\n' >"$base/usr/local/etc/lldpd.conf"
done
if [ "$mode" = product ];then
  mkdir -p "$ra/usr/local/bin" "$ra/cf/conf/freesense" "$ra/usr/local/share" "$ra/usr/local/etc/rc.d" "$ra/usr/local/www"
  chmod 0700 "$ra/cf/conf/freesense"
  install -m 0555 "$(realpath /usr/local/bin/php)" "$ra/usr/local/bin/php"
  cp -R product/FreeSense "$ra/usr/local/"
  cp -R product/share/FreeSense "$ra/usr/local/share/"
  cp product/product.php "$ra/"
  cp /etc/rc.subr "$ra/etc/"; mkdir "$ra/etc/defaults"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/etc/rc.d/freesense_lldp "$ra/usr/local/etc/rc.d/"
fi
jail -f /dev/null -c name="$a" host.hostname=router.lldp.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=neighbor.lldp.test path="$rb" persist vnet; jb=yes
for j in "$a" "$b"; do
  jexec "$j" /sbin/ldconfig -elf /lib /usr/lib /usr/local/lib /usr/local/lib/perl5/5.42/mach/CORE
  jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up
  jexec "$j" sysctl net.inet6.ip6.dad_count=0 >/dev/null
done
for i in 1 2; do
  edge=$(ifconfig epair create); other=${edge%a}b; ends="$ends $edge $other"
  ifconfig "$edge" description "$a"; ifconfig "$other" description "$a"
  ifconfig "$edge" vnet "$a"; ifconfig "$other" vnet "$b"
  if [ "$i" = 1 ]; then aa=$edge; ba=$other; net=192.0.2; else ab=$edge; bb=$other; net=198.51.100; fi
  jexec "$a" ifconfig "$edge" inet "$net.1/24" up; jexec "$b" ifconfig "$other" inet "$net.2/24" up
  jexec "$a" ifconfig "$edge" inet6 -ifdisabled; jexec "$a" ifconfig "$edge" inet6 "2001:db8:$i::1/64" alias
  jexec "$b" ifconfig "$other" inet6 -ifdisabled; jexec "$b" ifconfig "$other" inet6 "2001:db8:$i::2/64" alias
done
for j in "$a" "$b"; do
  if jexec "$j" route -n get -inet default >/dev/null 2>&1 || jexec "$j" route -n get -inet6 default >/dev/null 2>&1;then exit 1;fi
done
dp=/usr/local/sbin/lldpd; cp=/usr/local/sbin/lldpcli
sock=/var/run/freesense-lldpd/control.socket; pid=/var/run/freesense-lldpd/native.pid; conf=/dev/null
jexec "$a" "$dp" -vv >"$receipts/version" 2>&1
jexec "$a" "$dp" -h >"$receipts/help" 2>&1 || :
jexec "$a" "$cp" -h >"$receipts/cli-help" 2>&1 || :
start() {
  j=$1; base=$2; shift 2
  jexec "$j" "$dp" -d -u "$sock" -p "$pid" -O "$conf" "$@" >>"$base/run.log" 2>&1 &
  echo $! >"$base/monitor"
  for n in $(jot 80); do
    if jexec "$j" "$cp" -u "$sock" -f keyvalue show interfaces >"$base/interfaces" 2>/dev/null && grep -q 'lldp.' "$base/interfaces"; then return; fi
    sleep .1
  done
  cat "$base/run.log"; return 1
}
cli(){ j=$1; shift; jexec "$j" "$cp" -u "$sock" "$@"; }
mac_a=$(jexec "$a" ifconfig "$aa" ether |awk '$1=="ether"{print $2}')
mac_b=$(jexec "$a" ifconfig "$ab" ether |awk '$1=="ether"{print $2}')
capture(){
  tag=$1; dev=$2; mac=$3
  jexec "$b" /usr/sbin/tcpdump -p -nn -i "$dev" -U -w - "ether proto 0x88cc and ether src $mac" >"$receipts/$tag.pcap" 2>"$receipts/$tag.stats" &
  cap=$!
  for n in $(jot 40);do grep -q 'listening on' "$receipts/$tag.stats" && return; sleep .05; done
  cat "$receipts/$tag.stats";return 1
}
stop_capture(){
  kill -INT "$1"; wait "$1" || :
  tcpdump -n -e -v -r "$receipts/$2.pcap" >"$receipts/$2.txt" 2>/dev/null
}
if [ "$mode" != shape ];then
  capture active-selected "$ba" "$mac_a"; cap_a=$cap
  capture active-excluded "$bb" "$mac_b"; cap_b=$cap
fi
admin(){ jexec "$a" /usr/local/sbin/freesense-lldp "$@"; }
form(){ jexec "$a" /usr/local/bin/php /product.php "$@"; }
if [ "$mode" = product ];then
  form init "$aa" "$ab"
  rev_on=$(form save active); admin apply "$rev_on" >"$receipts/product-first.json"
  grep -Fq '"running":true' "$receipts/product-first.json"
  cat "$ra/var/run/freesense-lldpd/child.pid" >"$ra/monitor"
  admin apply "$rev_on" >"$receipts/product-repeat.json"
  cmp "$ra/monitor" "$ra/var/run/freesense-lldpd/child.pid"
else
  start "$a" "$ra" -l -I "$aa" -C "$aa" -m '192.0.2.1,2001:db8:1::1'
fi
{ jexec "$a" ps -aaxo pid,ppid,uid,gid,comm,args; jexec "$a" sockstat -ulw; jexec "$a" stat -f '%N uid=%u gid=%g mode=%Sp' "$sock"; jexec "$a" ls -l /var/run/freesense-lldpd;
  m=$(cat "$ra/monitor"); jexec "$a" procstat -b "$m"; jexec "$a" procstat -c "$m"; } >"$receipts/identity"
jexec "$a" sockstat --libxo json -ul >"$receipts/sockets.json"
jexec "$a" stat -f '%N inode=%i owner=%u:%g' "$sock" "$sock.lock" >"$receipts/owned-files"
if jexec "$a" lockf -kns -t 0 "$sock.lock" true;then echo 'live lockf acquired' >"$receipts/lock-state"; else echo 'live lockf busy' >"$receipts/lock-state";fi
for f in keyvalue json json0; do
  cli "$a" -f "$f" show interfaces details >"$receipts/interfaces-$f"; cli "$a" -f "$f" show chassis details >"$receipts/chassis-$f"
done
cli "$a" -f json0 show interfaces summary >"$receipts/interfaces-summary"
grep -Fq 'router.lldp.test' "$receipts/chassis-keyvalue"
if grep -q 'unapproved-global' "$receipts/chassis-keyvalue" || grep -Fq "lldp.$ab." "$receipts/interfaces-keyvalue";then exit 1;fi
printf '%s %s %s %s\n' "$aa" "$ba" "$ab" "$bb" >"$receipts/links"
if [ "$mode" = shape ];then echo 'Native LLDP foreground, process ownership and port shape captured.'; exit 0;fi
start "$b" "$rb" -l -I "$ba,$bb" -C "$ba" -m '192.0.2.2,2001:db8:1::2'
cli "$b" configure lldp tx-interval 1
cli "$a" update; cli "$b" update
neighbors(){
  j=$1; base=$2; peername=$3
  for n in $(jot 70); do
    cli "$j" -f keyvalue show neighbors details >"$base/neighbors"
    if grep -q "$peername" "$base/neighbors"; then return;fi
    sleep .15
  done
  cat "$base/neighbors"; return 1
}
neighbors "$a" "$ra" neighbor.lldp.test; neighbors "$b" "$rb" router.lldp.test
if [ "$mode" = product ];then
  form status >"$receipts/web-status.json"; grep -Fq 'neighbor.lldp.test' "$receipts/web-status.json"
  form http "$rev_on" >"$receipts/authenticated-http"
  cmp "$ra/monitor" "$ra/var/run/freesense-lldpd/child.pid"
  rev_ro=$(form save receive); admin apply "$rev_on" >"$receipts/stale-apply" 2>&1 && exit 1
  admin status >"$receipts/old-confirmed.json"
  grep -Fq "$rev_on" "$receipts/old-confirmed.json"
  mkdir -m 0700 "$ra/var/run/unrelated-lldp"
  alternate=/var/run/unrelated-lldp/ctl.sock
  jexec "$a" "$dp" -d -u "$alternate" -O /dev/null -r -I "$ab" >>"$ra/run.log" 2>&1 & outsider=$!
  for n in $(jot 50);do jexec "$a" "$cp" -u "$alternate" -f keyvalue show interfaces >"$ra/outsider" 2>/dev/null && grep -Fq "lldp.$ab." "$ra/outsider" && break; sleep .1; done
  grep -Fq "lldp.$ab." "$ra/outsider"
  jexec "$a" sh -c 'j=$(ps -p $$ -o jid= |tr -d " "); echo "jid=$j"; ps -aaxo jid,pid,ppid,uid,comm,args; pgrep -x lldpd || echo none; pgrep -j "$j" -x lldpd || echo no-numeric-jid; pgrep -j any -x lldpd || echo no-any-jid; sockstat -ulw' >"$receipts/concurrent-owners" 2>&1
  admin apply "$rev_ro" >"$receipts/foreign-preserve" 2>&1 && exit 1
  cmp "$ra/monitor" "$ra/var/run/freesense-lldpd/child.pid"
  admin status >"$receipts/confirmed-during-foreign.json"; grep -Fq "$rev_on" "$receipts/confirmed-during-foreign.json"
  jexec "$a" procstat -b "$outsider" |grep -Fq '/usr/local/sbin/lldpd'
  jexec "$a" "$cp" -u "$alternate" -f json0 show interfaces summary >"$receipts/independent-during-foreign"
  jexec "$a" kill -TERM "$outsider"; wait "$outsider" || :
fi
cp "$ra/neighbors" "$receipts/active-neighbors"; cp "$rb/neighbors" "$receipts/peer-neighbors"
cli "$a" -f json0 show neighbors details >"$receipts/neighbors.json"
sleep 2
stop_capture "$cap_a" active-selected; stop_capture "$cap_b" active-excluded
test -s "$receipts/active-selected.txt"; test ! -s "$receipts/active-excluded.txt"
grep -Fq '192.0.2.1' "$receipts/active-selected.txt"; grep -Fq '2001:db8:1::1' "$receipts/active-selected.txt"
! grep -Fq '198.51.100.1' "$receipts/active-selected.txt"
m=$(cat "$ra/monitor"); jexec "$a" procstat -b "$m" |grep -Fq '/usr/local/sbin/lldpd'
if [ "$mode" = product ];then
  admin stop >"$receipts/product-stop.json"; form status >"$receipts/stopped-web.json"
  test ! -e "$ra$sock" && test ! -e "$ra$sock.lock"
  mv "$ra/var/run/freesense-lldpd" "$ra/var/run/previous-volatile-state"
  jexec "$a" /usr/local/etc/rc.d/freesense_lldp start >"$receipts/boot-confirmed.json"; grep -Fq "$rev_on" "$receipts/boot-confirmed.json"
  cli "$a" -f keyvalue show configuration >"$receipts/boot-config"; grep -q 'receive-only=no\|rx-only=no' "$receipts/boot-config"
  admin stop >"$receipts/stopped-again.json"
else
  jexec "$a" kill -TERM "$m"; wait "$m" || :
fi
for n in $(jot 60); do
  jexec "$a" sockstat -ulw |grep -Fq "$sock" || break; sleep .05
done
jexec "$a" sockstat --libxo json -ul >"$receipts/stopped-sockets.json"
if grep -Fq "$sock" "$receipts/stopped-sockets.json";then exit 1;fi
jexec "$a" ls -la /var/run/freesense-lldpd >"$receipts/stopped-directory"
if [ -f "$ra$sock.lock" ];then
  jexec "$a" lockf -kns -t 0 "$sock.lock" true && echo 'released lockf acquired on retained inode' >>"$receipts/lock-state"
fi
capture receive-selected "$ba" "$mac_a"; cap_a=$cap
capture receive-excluded "$bb" "$mac_b"; cap_b=$cap
if [ "$mode" = product ];then
  form apply "$rev_ro" >"$receipts/product-receive.json"; grep -Fq '"running":true' "$receipts/product-receive.json"
else
  start "$a" "$ra" -r -I "$aa"
fi
cli "$b" update
neighbors "$a" "$ra" neighbor.lldp.test
cp "$ra/neighbors" "$receipts/receive-neighbors"
if grep -Fq "lldp.$ab." "$ra/neighbors";then exit 1;fi
cli "$a" -f json0 show configuration >"$receipts/receive-config.json"
sleep 3
stop_capture "$cap_a" receive-selected; stop_capture "$cap_b" receive-excluded
test ! -s "$receipts/receive-selected.txt"; test ! -s "$receipts/receive-excluded.txt"
if [ "$mode" = product ];then
  admin stop >"$receipts/before-foreign.json"
  start "$a" "$ra" -r -I "$aa"; foreign=$(cat "$ra/monitor")
  admin start >"$receipts/foreign-refused" 2>&1 && exit 1
  jexec "$a" procstat -b "$foreign"|grep -Fq '/usr/local/sbin/lldpd'
  cli "$a" -f json0 show interfaces summary >"$receipts/foreign-still-serving"
  jexec "$a" kill -TERM "$foreign"; wait "$foreign" || :
  sleep .25
  rm -f "$ra$sock" "$ra$sock.lock"
  admin start >"$receipts/restored-after-foreign.json"; grep -Fq "$rev_ro" "$receipts/restored-after-foreign.json"
  jexec "$a" ifconfig "$aa" down
  admin start >"$receipts/stale-binding" 2>&1 && exit 1
  admin status >"$receipts/withdrawn.json" && exit 1
  grep -Fq '"running":false' "$receipts/withdrawn.json"
  jexec "$a" ifconfig "$aa" up
  admin start >"$receipts/recovered.json"; grep -Fq "$rev_ro" "$receipts/recovered.json"
  rev_off=$(form save off); form apply "$rev_off" >"$receipts/disabled.json"; grep -Fq '"state":"disabled"' "$receipts/disabled.json"
fi
echo 'Verified real LLDP peers, exact allowlist, dual-stack management addresses and receive-only silence.'
