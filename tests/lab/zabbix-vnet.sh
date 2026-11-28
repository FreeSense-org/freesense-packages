#!/bin/sh
# shellcheck disable=SC2016,SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise Zabbix in disconnected FreeBSD VNETs using only a verified extracted runtime.
set -eu
[ "$#" -eq 2 ]; [ "$1" = --private-zabbix-lab ]; [ "$(uname -sm)" = 'FreeBSD amd64' ]; [ "$(id -u)" = 0 ]
exec 3>&1
mode=$2
case "$mode" in shape|product) ;; *) exit 64;; esac
work=$(pwd -P); receipts=$work/receipts
case "$work" in /tmp/fs-zabbix-test.????????) ;; *) exit 64;; esac
test -d "$receipts" && test ! -L "$receipts" && test -f "$work/zabbix7-agent.pkg"
ra=$work/router; rb=$work/peer; native=$work/native
a=fsza_a_${work##*.}; b=fsza_b_${work##*.}
ja=no; jb=no; mounts=''; ends=''
footprint() {
  { ifconfig -l; jls -n name path |sort; mount -p |awk '{print $2}'|sort; ps -axo pid,comm|awk '$2=="zabbix_agentd"{print}';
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
  echo "Host interfaces, jails, routes, PF, mounts, installed package DB and Zabbix processes: $before -> $after" >&3
  [ "$after" = "$before" ] || result=1
  exit "$result"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$native/usr/local/lib" "$native/usr/local/sbin"
for archive in *.pkg; do
  tar -tf "$archive" |awk '/^\/usr\/local\/lib\/(lib[^\/]*\.so(\..*)?)$/ || /^\/usr\/local\/sbin\/zabbix_agentd$/ || /^\/usr\/local\/bin\/zabbix_get$/' >members
  [ ! -s members ] || tar -xf "$archive" -C "$native" -T members 2>/dev/null
done
install -m 0555 "$(realpath /usr/local/bin/php)" "$native/usr/local/bin/php"
install -m 0555 "$(realpath /usr/local/lib/libxml2.so.16)" "$native/usr/local/lib/libxml2.so.16"

if [ "$mode" = product ];then
  install -m 0555 product/sbin/freesense-zabbix-agent "$native/usr/local/sbin/"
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
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\nzabbix:*:122:122::0:0:Zabbix:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\nzabbix:*:122:\n' >"$base/etc/group"
  pwd_mkdb -p -d "$base/etc" "$base/etc/master.passwd"
  printf 'hosts: files\n' >"$base/etc/nsswitch.conf"; printf '127.0.0.1 localhost\n' >"$base/etc/hosts"
  cp /etc/protocols /etc/services "$base/etc"

done
 
if [ "$mode" = product ];then
  mkdir -p "$ra/usr/local/bin" "$ra/cf/conf/freesense" "$ra/usr/local/share" "$ra/usr/local/libexec" "$ra/usr/local/etc/rc.d" "$ra/usr/local/www"
  chmod 0700 "$ra/cf/conf/freesense"

  cp -R product/FreeSense "$ra/usr/local/"
  cp -R product/share/FreeSense "$ra/usr/local/share/"
  install -m 0555 product/libexec/freesense-daemon-exec "$ra/usr/local/libexec/"
  cp zabbix-operator.php "$ra/operator.php"

  cp /etc/rc.subr "$ra/etc/"; mkdir "$ra/etc/defaults"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/etc/rc.d/freesense_zabbix_agent "$ra/usr/local/etc/rc.d/"
fi
jail -f /dev/null -c name="$a" host.hostname=router.zabbix.test path="$ra" persist vnet sysvsem=new sysvshm=new; ja=yes
jail -f /dev/null -c name="$b" host.hostname=neighbor.zabbix.test path="$rb" persist vnet; jb=yes
for j in "$a" "$b"; do
  jexec "$j" /sbin/ldconfig -elf /lib /usr/lib /usr/local/lib 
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
router(){ jexec "$a" "$@"; }
peer(){ jexec "$b" "$@"; }
router /usr/local/sbin/zabbix_agentd -V |head -1 >"$receipts/version"
peer /usr/local/bin/zabbix_get -V |head -1 >"$receipts/client-version"
router id zabbix >"$receipts/account"
if [ "$mode" = shape ];then
  mkdir "$ra/var/run/freesense-zabbix-pid";chown 122:122 "$ra/var/run/freesense-zabbix-pid";chmod 0700 "$ra/var/run/freesense-zabbix-pid"
  cat >"$ra/cfg/agent.conf" <<'CFG'
Server=192.0.2.2,2001:db8:1::2
Hostname=router.zabbix.test
ListenIP=192.0.2.1,2001:db8:1::1
ListenPort=18050
StartAgents=2
LogType=console
User=zabbix
AllowRoot=0
PidFile=/var/run/freesense-zabbix-pid/agent.pid
AllowKey=agent.ping
DenyKey=*
CFG
  router /usr/local/sbin/zabbix_agentd -T -c /cfg/agent.conf >"$receipts/validated"
  router /usr/local/sbin/zabbix_agentd -f -c /cfg/agent.conf >"$work/raw" 2>&1 & wrapper=$!
  sleep .5
  grep -E 'cannot|failed|disabled|denied|allowed|IPC' "$work/raw" |head -12 >"$receipts/native-message" || :
  router ps -axo pid,ppid,euid,comm,args|awk '$4=="zabbix_agentd"' >"$receipts/processes"
  router sockstat -46lq|awk '$2~/^zabbix/' >"$receipts/listeners"
  test -s "$receipts/listeners";peer /usr/local/bin/zabbix_get -s 192.0.2.1 -I 192.0.2.2 -p 18050 -t 2 -k agent.ping |grep -qx 1
  pid=$(cat "$ra/var/run/freesense-zabbix-pid/agent.pid");router kill -TERM "$pid";wait "$wrapper"
else
  form(){ router /usr/local/bin/php -d display_errors=stderr -d zend.exception_ignore_args=1 /operator.php "$@"; }
  ctl(){ router /usr/local/sbin/freesense-zabbix-agent "$@"; }
  get(){ peer /usr/local/bin/zabbix_get -t 2 -s "$1" -I "$2" -p "$3" -k "$4"; }
  form init "$aa" "$ab" >"$receipts/php";form status >"$receipts/disabled.json"
  form enable >"$receipts/draft";form apply >"$receipts/current";cmp "$receipts/draft" "$receipts/current"
  pid=$(cat "$ra/var/run/freesense-zabbix-agent/child.pid")
  router procstat -b "$pid" >"$receipts/executable";router procstat -c "$pid" >"$receipts/arguments"
  router ps -axo pid,ppid,euid,comm,args |awk '$4=="zabbix_agentd"' >"$receipts/processes"
  router sockstat -46lq|awk '$2~/^zabbix/' >"$receipts/listeners"
  test "$(router ps -p "$pid" -o uid= |tr -d ' ')" = 122
  form apply >/dev/null;test "$(cat "$ra/var/run/freesense-zabbix-agent/child.pid")" = "$pid";form status >"$receipts/active.json"
  grep -q '"running":true' "$receipts/active.json"
  for f in 4 6;do
    if [ "$f" = 4 ];then server=192.0.2.1;src=192.0.2.2;else server=2001:db8:1::1;src=2001:db8:1::2;fi
    for key in agent.ping agent.hostname agent.version system.uptime system.cpu.num 'system.cpu.load[all,avg1]' 'vm.memory.size[total]' 'vm.memory.size[available]';do
      value=$(get "$server" "$src" 18050 "$key");case "$key" in
        agent.ping) test "$value" = 1;; agent.hostname) test "$value" = router.zabbix.test;; agent.version) test "$value" = 7.0.32;;
        *) printf '%s' "$value" |grep -Eq '^[0-9]+([.][0-9]+)?$';; esac
      printf '%s %s accepted\n' "$f" "$key" >>"$receipts/items"
    done
    for key in agent.variant 'system.cpu.load[all,avg5]';do
      get "$server" "$src" 18050 "$key" >"$work/denied" 2>&1 || :;grep -Eq 'ZBX_NOTSUPPORTED|not supported|Unsupported item' "$work/denied"
      printf '%s %s denied\n' "$f" "$key" >>"$receipts/items"
    done
  done
  peer ifconfig "$ba" inet 192.0.2.3/32 alias
  if get 192.0.2.1 192.0.2.3 18050 agent.ping >"$work/denied-peer" 2>&1;then exit 1;fi
  grep -Eiq 'access|reset|empty response|read.*response|connection closed' "$work/denied-peer"
  if get 198.51.100.1 198.51.100.2 18050 agent.ping >"$work/denied-link" 2>&1;then exit 1;fi
  form change >"$receipts/changed";router /usr/local/bin/php -r '$s=stream_socket_server("tcp://192.0.2.1:18051");if(!$s)exit(1);touch("/tmp/holding");while(!is_file("/tmp/release"))usleep(50000);' >"$work/hold" 2>&1 & holder=$!
  for n in $(jot 40);do test -f "$ra/tmp/holding" && break;sleep .05;done;test -f "$ra/tmp/holding"
  if ctl apply "$(cat "$receipts/changed")" >"$work/conflict" 2>&1;then exit 1;fi
  test "$(cat "$ra/var/run/freesense-zabbix-agent/child.pid")" = "$pid"
  kill -0 "$holder"
  get 192.0.2.1 192.0.2.2 18050 agent.ping |grep -qx 1
  touch "$ra/tmp/release";wait "$holder"
  ctl stop >/dev/null;router /usr/local/etc/rc.d/freesense_zabbix_agent onestart >"$receipts/cold-start.json"
  get 192.0.2.1 192.0.2.2 18050 agent.ping|grep -qx 1
  form apply >/dev/null;get 192.0.2.1 192.0.2.2 18051 agent.ping|grep -qx 1
  ctl stop >/dev/null;router ifconfig "$aa" inet 192.0.2.1 delete
  if ctl start >"$work/absent-address" 2>&1;then exit 1;fi
  if router sockstat -46lq|awk '$2~/^zabbix/{hit++}END{exit(!hit)}';then exit 1;fi
  router ifconfig "$aa" inet 192.0.2.1/24 up
  ctl start >/dev/null;get 192.0.2.1 192.0.2.2 18051 agent.ping|grep -qx 1
  form disable >/dev/null;form apply >/dev/null;form status >"$receipts/stopped.json";grep -q '"state":"disabled"' "$receipts/stopped.json"
  if get 192.0.2.1 192.0.2.2 18051 agent.ping >"$work/stopped" 2>&1;then exit 1;fi
  echo 'Dual-stack passive checks, read-only grants, restricted clients and item list, conflict preservation, cold replay, approved new port and removal passed.'
fi
