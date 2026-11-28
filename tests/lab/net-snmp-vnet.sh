#!/bin/sh
# shellcheck disable=SC2016,SC2034,SC2086
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise Net-SNMP in disconnected FreeBSD VNETs using only a verified extracted runtime.
set -eu
[ "$#" -eq 2 ] && [ "$1" = --private-net-snmp-lab ] && [ "$(uname -sm)" = 'FreeBSD amd64' ] && [ "$(id -u)" = 0 ]
mode=$2
case "$mode" in shape|packets|product) ;; *) exit 64;; esac
work=$(pwd -P); receipts=$work/receipts
case "$work" in /tmp/fs-snmp-test.????????) ;; *) exit 64;; esac
test -d "$receipts" && test ! -L "$receipts" && test -f "$work/net-snmp.pkg"
ra=$work/router; rb=$work/peer; native=$work/native
a=fssn_a_${work##*.}; b=fssn_b_${work##*.}
ja=no; jb=no; mounts=''; ends=''
footprint() {
  { ifconfig -l; jls -n name path |sort; mount -p |awk '{print $2}'|sort; ps -axo pid,comm|awk '$2=="snmpd"||$2=="snmptrapd"{print}';
    stat -f '%d:%i:%z:%m' /var/db/pkg/local.sqlite; route -n get -inet default 2>/dev/null || :; pfctl -sr 2>/dev/null || :; } | sha256 -q
}
before=$(footprint)
cleanup(){
  result=$?; trap - EXIT HUP INT TERM
  set +e
  if [ "$jb" = yes ];then [ "$(jls -j "$b" -n path)" = "path=$rb" ] && jail -f /dev/null -r "$b" || result=1; fi
  if [ "$ja" = yes ];then [ "$(jls -j "$a" -n path)" = "path=$ra" ] && jail -f /dev/null -r "$a" || result=1; fi
  for dev in $ends; do
    if ifconfig "$dev" >if 2>/dev/null;then grep -Fq "description: $a" if && ifconfig "$dev" destroy || result=1; fi
  done
  for p in $mounts; do umount "$p" || result=1; done
  after=$(footprint)
  echo "Host interfaces, jails, routes, PF, mounts, installed package DB and Net-SNMP processes: $before -> $after"
  [ "$after" = "$before" ] || result=1
  exit "$result"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$native/usr/local/lib" "$native/usr/local/sbin"
for archive in *.pkg; do
  tar -tf "$archive" |awk '/^\/usr\/local\/lib\/(lib[^\/]*\.so(\..*)?|perl5\/[0-9.]+\/mach\/CORE\/libperl\.so.*)$/ || /^\/usr\/local\/sbin\/snmpd$/ || /^\/usr\/local\/bin\/snmp(get|set|walk)$/' >members
  tar -xf "$archive" -C "$native" -T members 2>/dev/null
done
install -m 0555 "$(realpath /usr/local/bin/php)" "$native/usr/local/bin/php"
install -m 0555 "$(realpath /usr/local/lib/libpcre2-8.so.0)" "$native/usr/local/lib/libpcre2-8.so.0"
if [ "$mode" = product ];then
  install -m 0555 product/sbin/freesense-net-snmp "$native/usr/local/sbin/"
  install -m 0555 product/sbin/freesense-web "$native/usr/local/sbin/"
fi
for base in "$ra" "$rb"; do
  mkdir -p "$base/etc" "$base/var/run" "$base/cfg" "$base/store" "$base/tmp" "$base/dev" "$base/usr/local/sbin" "$base/usr/local/lib" "$base/usr/local/etc"
  chmod 0700 "$base/cfg" "$base/store"
  for p in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share; do
    mkdir -p "$base/$p"
    mount -t nullfs -o ro "/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  for p in usr/local/lib usr/local/sbin usr/local/bin; do
    mkdir -p "$base/$p"; mount -t nullfs -o ro "$native/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  mount -t devfs devfs "$base/dev"; mounts="$base/dev $mounts"
  devfs -m "$base/dev" rule -s 4 applyset
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\nnobody:*:65534:65534::0:0:nobody:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\nnobody:*:65534:\n' >"$base/etc/group"
  pwd_mkdb -p -d "$base/etc" "$base/etc/master.passwd"
  printf 'hosts: files\n' >"$base/etc/nsswitch.conf"; printf '127.0.0.1 localhost\n' >"$base/etc/hosts"
  cp /etc/protocols /etc/services "$base/etc"
  mkdir -p "$base/usr/local/etc/snmp"; printf 'sysName unauthorized-default.invalid\n' >"$base/usr/local/etc/snmp/snmpd.conf"
done
 
if [ "$mode" = product ];then
  mkdir -p "$ra/usr/local/bin" "$ra/cf/conf/freesense" "$ra/usr/local/share" "$ra/usr/local/libexec" "$ra/usr/local/etc/rc.d" "$ra/usr/local/www"
  chmod 0700 "$ra/cf/conf/freesense"

  cp -R product/FreeSense "$ra/usr/local/"
  cp -R product/share/FreeSense "$ra/usr/local/share/"
  install -m 0555 product/libexec/freesense-daemon-exec "$ra/usr/local/libexec/"
  cp net-snmp-operator.php "$ra/operator.php"
  cp daemon-descriptors.php "$ra/descriptor-test.php"
  cp /etc/rc.subr "$ra/etc/"; mkdir "$ra/etc/defaults"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/etc/rc.d/freesense_net_snmp "$ra/usr/local/etc/rc.d/"
fi
jail -f /dev/null -c name="$a" host.hostname=router.snmp.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=neighbor.snmp.test path="$rb" persist vnet; jb=yes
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
umask 077
jexec "$a" /usr/local/sbin/snmpd -v >"$receipts/version" 2>&1
jexec "$a" /usr/local/sbin/snmpd -h >"$receipts/help" 2>&1 || :
mkdir -p "$rb/good-v3" "$rb/bad-v3" "$rb/good-v2" "$rb/other-v2" "$rb/bad-v2"
openssl rand -hex 20 >"$work/auth";openssl rand -hex 20 >"$work/priv";openssl rand -hex 20 >"$work/community"
# Secrets are written from private temporary files using shell builtins. No secret enters an argv, environment, log or receipt.
{
  echo 'agentAddress udp:192.0.2.1:1161,udp6:[2001:db8:1::1]:1161'
  echo 'sysName Private-Lab-Agent'
  echo 'engineID fresh-local-id';echo 'oldEngineID 0x80001f880466726573682d6c6f63616c2d6964';echo 'engineBoots 41'
  printf 'createUser meter SHA -m 0x';tr -d '\n' <"$work/auth";printf ' AES -m 0x';cat "$work/priv"
  printf 'com2sec local 192.0.2.2/32 ';cat "$work/community"
  printf 'com2sec6 local6 2001:db8:1::2/128 ';cat "$work/community"
  echo 'group pollers v2c local'
  echo 'group pollers v2c local6'
  echo 'view systems included .1.3.6.1.2.1.1';echo 'view users included .1.3.6.1.2.1.1'
  echo 'view users included .1.3.6.1.6.3.10.2.1'
  echo 'access pollers "" v2c noauth exact systems none none'
  echo 'rouser meter priv -V users'
} >"$ra/cfg/agent.conf"
{
  echo 'defVersion 3';echo 'defSecurityName meter';echo 'defSecurityLevel authPriv';echo 'defAuthType SHA';echo 'defPrivType AES'
  printf 'defAuthMasterKey 0x';cat "$work/auth";printf 'defPrivMasterKey 0x';cat "$work/priv"
} >"$rb/good-v3/snmp.conf"
sed '/defAuthMasterKey/d' "$rb/good-v3/snmp.conf" >"$rb/bad-v3/snmp.conf"
{ printf 'defAuthMasterKey 0x';openssl rand -hex 20; } >>"$rb/bad-v3/snmp.conf"
{ echo 'defVersion 2c';printf 'defCommunity ';cat "$work/community"; } >"$rb/good-v2/snmp.conf"
cp "$rb/good-v2/snmp.conf" "$rb/other-v2/snmp.conf";echo 'clientaddr 192.0.2.3' >>"$rb/other-v2/snmp.conf"
{ echo 'defVersion 2c';printf 'defCommunity ';openssl rand -hex 20; } >"$rb/bad-v2/snmp.conf"
jexec "$b" ifconfig "$ba" inet 192.0.2.3/32 alias
start_agent(){
  jexec "$a" env SNMPCONFPATH=/cfg SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/sbin/snmpd -f -Lo -C -c /cfg/agent.conf -I -smux -u nobody -g nobody >"$ra/private.log" 2>&1 & agent=$!
  for n in $(jot 50);do jexec "$a" sockstat -46l >"$receipts/listeners"
    if awk -v p="$agent" '$3==p && $5=="udp4" && $6=="192.0.2.1:1161"{found=1} END{exit !found}' "$receipts/listeners";then return;fi;sleep .06
  done
  echo 'Native daemon did not open the requested IPv4 listener.';return 1
}
query(){
  conf=$1;transport=$2;oid=$3
  jexec "$b" env SNMPCONFPATH="/$conf" SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/bin/snmpget -r 0 -t .3 -Oqv "$transport" "$oid"
}
denied(){
  if query "$@" >"$rb/response" 2>/dev/null && ! grep -Eq 'No Such (Object|Instance)' "$rb/response";then return 1;fi
}
v4=udp:192.0.2.1:1161; v6='udp6:[2001:db8:1::1]:1161'
name=.1.3.6.1.2.1.1.5.0; engine=.1.3.6.1.6.3.10.2.1
start_agent; echo 'Agent opened selected dual-stack listeners.'
jexec "$a" procstat -b "$agent" >"$receipts/executable";jexec "$a" procstat -c "$agent" >"$receipts/arguments"
jexec "$a" ps -o uid,gid,pid,comm -p "$agent" >"$receipts/identity"
jexec "$a" sockstat -ul >"$receipts/unix-listeners"
if ! query good-v3 "$v4" "$name" >"$receipts/v3-ipv4" 2>/dev/null;then
  awk '/Unknown token/{print "Unknown daemon token at line",NR} /Error|error|failed/{print "Native diagnostic at line",NR}' "$ra/private.log" >"$receipts/diagnostic-kinds"
  echo 'Authenticated SHA/AES query failed.';exit 1
fi
query good-v3 "$v6" "$name" >"$receipts/v3-ipv6" 2>/dev/null
query good-v2 "$v4" "$name" >"$receipts/v2-ipv4" 2>/dev/null
query good-v2 "$v6" "$name" >"$receipts/v2-ipv6" 2>/dev/null
grep -Fq 'Private-Lab-Agent' "$receipts/v3-ipv4";grep -Fq 'Private-Lab-Agent' "$receipts/v3-ipv6";grep -Fq 'Private-Lab-Agent' "$receipts/v2-ipv4"
query good-v3 "$v4" "$engine.1.0" >"$receipts/engine-id" 2>/dev/null;query good-v3 "$v4" "$engine.2.0" >"$receipts/boots" 2>/dev/null
denied bad-v3 "$v4" "$name";denied bad-v2 "$v4" "$name";denied other-v2 "$v4" "$name"
denied good-v3 udp:198.51.100.1:1161 "$name";denied good-v3 "$v4" .1.3.6.1.2.1.2.1.0
if jexec "$b" env SNMPCONFPATH=/good-v3 SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/bin/snmpset -r 0 -t .3 "$v4" "$name" s Private-Change >"$rb/response" 2>/dev/null;then exit 1;fi
if jexec "$b" env SNMPCONFPATH=/good-v3 SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/bin/snmpget -l authNoPriv -r 0 -t .3 "$v4" "$name" >"$rb/response" 2>/dev/null && ! grep -Eq 'No Such (Object|Instance)' "$rb/response";then exit 1;fi
if jexec "$b" env SNMPCONFPATH=/good-v2 SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/bin/snmpget -v1 -r 0 -t .3 -Oqv "$v4" "$name" >"$rb/response" 2>/dev/null;then exit 1;fi
echo 'Verified wrong key, wrong community, unapproved source, unselected interface, outside view and SNMPv1 denials.'
jexec "$a" kill -TERM "$agent";wait "$agent" || :
find "$ra/store" -type f | sed "s|^$ra||" >"$receipts/native-persistence-files"
stat -f '%u:%g %Lp' "$ra/store" "$ra/store/snmpd.conf" >"$receipts/native-persistence-modes"
sed -i '' 's/^engineBoots 41$/engineBoots 42/' "$ra/cfg/agent.conf"
cat >>"$ra/cfg/agent.conf" <<'HOST'
sysLocation North Wing "Shelf" # 9
sysContact Engineer\Desk
sysDescr Private server\

HOST
start_agent; query good-v3 "$v4" "$engine.1.0" >"$receipts/restarted-id" 2>/dev/null
query good-v3 "$v4" "$engine.2.0" >"$receipts/restarted-boots" 2>/dev/null
cmp "$receipts/engine-id" "$receipts/restarted-id"
test "$(($(cat "$receipts/boots")+1))" = "$(cat "$receipts/restarted-boots")"
for pair in '1 description' '4 contact' '6 location';do
  set -- $pair
  query good-v3 "$v4" ".1.3.6.1.2.1.1.$1.0" >"$receipts/host-$2" 2>/dev/null
done
jexec "$a" kill -TERM "$agent";wait "$agent" || :
echo 'Confirmed stable configured engine identity and advancing boots after native restart.'
if [ "$mode" = product ];then
  form(){ jexec "$a" /usr/local/bin/php -d display_errors=stderr /operator.php "$@"; }
  service(){ jexec "$a" /usr/local/sbin/freesense-net-snmp "$@"; }
  run=/var/run/freesense-net-snmp
  vault=$ra/fixture-secrets;mkdir -m 0700 "$vault"
  for k in clockAuth clockPriv;do openssl rand -hex 18 >"$vault/$k";done
  for n in 1 2;do
    for k in auth priv community;do openssl rand -hex 18 >"$vault/$k$n";done
    mkdir -m 0700 "$rb/product-v3-$n" "$rb/product-v2-$n"
    {
      echo 'defVersion 3';echo 'defSecurityName meter';echo 'defSecurityLevel authPriv';echo 'defAuthType SHA';echo 'defPrivType AES'
      printf 'defAuthPassphrase ';cat "$vault/auth$n";printf 'defPrivPassphrase ';cat "$vault/priv$n"
    } >"$rb/product-v3-$n/snmp.conf"
    { echo 'defVersion 2c';printf 'defCommunity ';cat "$vault/community$n"; } >"$rb/product-v2-$n/snmp.conf"
  done
  mkdir -m 0700 "$rb/engine-clock"
  {
    echo 'defVersion 3';echo 'defSecurityName engineclock';echo 'defSecurityLevel authPriv';echo 'defAuthType SHA';echo 'defPrivType AES'
    printf 'defAuthPassphrase ';cat "$vault/clockAuth";printf 'defPrivPassphrase ';cat "$vault/clockPriv"
  } >"$rb/engine-clock/snmp.conf"
  engine_sample(){
    query engine-clock "$v4" "$engine.1.0" >"$receipts/engine-$1-id"
    query engine-clock "$v4" "$engine.2.0" >"$receipts/engine-$1-boots"
  }
  form init "$aa" "$ab" >"$receipts/php-version"
  descriptor_code=0
  jexec "$a" /usr/local/bin/php /descriptor-test.php /usr/local >"$receipts/supervised-stdio" || descriptor_code=$?
  (
    for n in $(jot 200);do
      jexec "$a" sockstat -46lq >"$work/during"
      if grep -q 'snmpd' "$work/during";then
        cp "$work/during" "$receipts/http-startup-sockets";jexec "$a" sockstat -ulq >"$receipts/http-startup-unix"
        pid=$(awk '$2=="snmpd"{print $3;exit}' "$work/during")
        jexec "$a" procstat -f "$pid" >"$receipts/http-startup-fds"
        break
      fi
      sleep .02
    done
  ) & watcher=$!
  if ! rev=$(form enroll);then
    wait "$watcher" || :
    jexec "$a" find "$run" -maxdepth 2 -exec stat -f '%u:%g %Lp %N' '{}' ';' >"$receipts/failed-native-ownership"
    jexec "$a" sockstat -46l >"$receipts/failed-sockets"
    if [ ! -e "$ra$run/child.pid" ] && ! grep -Fq 'snmpd' "$receipts/failed-sockets";then
      mv "$ra$run" "$ra/failed-run";form diagnose >&2
      jexec "$a" sockstat -46l >"$receipts/direct-sockets"
      jexec "$a" sockstat -46lq >"$receipts/direct-sockets-short"
      jexec "$a" ps -ax -o pid,uid,gid,comm |grep -E 'snmpd|daemon' >"$receipts/direct-processes" || :
    fi
    exit 1
  fi
  wait "$watcher"
  if grep -q ' TCP ' "$receipts/http-startup-fds";then echo 'The polling agent inherited a management socket.';exit 1;fi
  service status >"$receipts/approved";pid=$(cat "$ra$run/child.pid")
  service apply "$rev" >"$receipts/repeated";test "$pid" = "$(cat "$ra$run/child.pid")"
  form status >"$receipts/http-read.json"
  engine_sample first
  query product-v3-1 "$v4" "$name" >"$receipts/product-v3-ipv4"
  query product-v3-1 "$v6" "$name" >"$receipts/product-v3-ipv6"
  query product-v2-1 "$v4" "$name" >"$receipts/product-v2-ipv4"
  for output in "$receipts"/product-v*;do grep -Fq 'Private-Polling-Agent' "$output";done
  mkdir "$rb/product-unselected";cp "$rb/product-v2-1/snmp.conf" "$rb/product-unselected/snmp.conf";echo 'clientaddr 192.0.2.3' >>"$rb/product-unselected/snmp.conf"
  denied product-unselected "$v4" "$name";denied product-v3-1 udp:198.51.100.1:1161 "$name";denied product-v3-1 "$v4" .1.3.6.1.2.1.2.1.0
  if jexec "$b" env SNMPCONFPATH=/product-v3-1 SNMP_PERSISTENT_DIR=/store MIBS='' /usr/local/bin/snmpset -r 0 -t .3 "$v4" "$name" s private-change >"$rb/response" 2>/dev/null;then exit 1;fi
  jexec "$a" sockstat -46l >"$receipts/product-sockets";jexec "$a" procstat -c "$pid" >"$receipts/product-argv"
  rotated=$(form rotate);service status >"$receipts/rotated"
  engine_sample rotated
  query product-v3-2 "$v4" "$name" >"$receipts/rotated-v3";query product-v2-2 "$v4" "$name" >"$receipts/rotated-v2"
  denied product-v3-1 "$v4" "$name";denied product-v2-1 "$v4" "$name"
  echo 'HTTP approval, scoped read-only polling and credential rotation passed.'
  pid=$(cat "$ra$run/child.pid")
  revision=$(form reject)
  jexec "$a" /usr/local/bin/php -r '$s=stream_socket_server("udp://192.0.2.1:1162",$errno,$errstr,STREAM_SERVER_BIND);if (!$s) exit(1);sleep(30);' >/dev/null 2>&1 & foreign=$!
  for n in $(jot 60);do jexec "$a" sockstat -4l |awk -v p="$foreign" '$3==p && $6=="192.0.2.1:1162"{found=1}END{exit !found}' && break;sleep .05;done
  if service apply "$revision" >"$receipts/occupied-refused" 2>&1;then exit 1;fi
  test "$pid" = "$(cat "$ra$run/child.pid")";jexec "$a" kill -0 "$foreign"
  query product-v3-2 "$v6" "$name" >"$receipts/previous-still-polls"
  jexec "$a" kill -TERM "$foreign";wait "$foreign" || :
  # Reserve the proposed UDP port only after the old supervised PID file has gone, so preflight passes.
  jexec "$a" /usr/local/bin/php /operator.php hold-replacement >/dev/null 2>&1 & holder=$!
  for n in $(jot 100);do [ -f "$ra/tmp/replacement-watcher" ] && break;sleep .02;done
  test "$(cat "$ra/tmp/replacement-watcher")" = armed
  if service apply "$revision" >"$receipts/late-bind-refused" 2>&1;then exit 1;fi
  test "$(cat "$ra/tmp/replacement-watcher")" = bound
  service status >"$receipts/compensated";cmp "$receipts/rotated" "$receipts/compensated"
  engine_sample recovered
  test "$pid" != "$(cat "$ra$run/child.pid")"
  query product-v3-2 "$v4" "$name" >"$receipts/compensated-poll";jexec "$a" kill -0 "$holder"
  jexec "$a" kill -TERM "$holder";wait "$holder" || :
  service stop >"$receipts/stopped";mv "$ra$run" "$ra/old-snmp-run"
  jexec "$a" /usr/local/etc/rc.d/freesense_net_snmp start >"$receipts/cold"
  service status >"$receipts/replayed";cmp "$receipts/rotated" "$receipts/replayed"
  engine_sample cold
  last=0
  for phase in first rotated recovered cold;do
    cmp "$receipts/engine-first-id" "$receipts/engine-$phase-id"
    count=$(cat "$receipts/engine-$phase-boots");test "$count" -gt "$last";last=$count
  done
  query product-v3-2 "$v6" "$name" >"$receipts/cold-poll";denied product-v3-2 udp:192.0.2.1:1162 "$name"
  jexec "$a" ifconfig "$aa" inet6 2001:db8:1::1 -alias
  if service start >"$receipts/address-withdrawal" 2>&1;then exit 1;fi
  denied product-v3-2 "$v4" "$name"
  jexec "$a" ifconfig "$aa" inet6 2001:db8:1::1/64 alias
  service start >"$receipts/active-again";query product-v3-2 "$v6" "$name" >"$receipts/address-restored"
  form remove-polling >"$receipts/removed";denied product-v3-2 "$v4" "$name";denied product-v2-2 "$v4" "$name"
  engine_sample narrowed
  form disable >"$receipts/disabled-draft";form withdraw >"$receipts/disabled-revision"
  if service status >"$receipts/disabled";then exit 1;fi
  denied product-v3-2 "$v4" "$name";denied product-v2-2 "$v4" "$name"
  denied engine-clock "$v4" "$engine.2.0"
  echo 'Foreign bind refusal preserved active monitoring; rc replay and explicit withdrawal passed.'
  test "$descriptor_code" = 0
fi
