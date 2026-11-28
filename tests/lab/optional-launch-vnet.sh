#!/bin/sh
# shellcheck disable=SC2016,SC2034,SC2043
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run a signed collector and exporter entirely inside two isolated FreeBSD VNETs.
set -eu
test "$#" = 1 && test "$1" = --private-launch-lab && test "$(id -u)" = 0 && test "$(uname -sm)" = 'FreeBSD amd64'
mode=launch
work=$(pwd -P); case "$work" in /tmp/fs-launch-test.????????) ;; *) exit 64;; esac
rec=$work/receipts; test -d "$rec" && test ! -L "$rec" && test -f "$work/softflowd.pkg"
a=fslaunch_a_${work##*.}; b=fslaunch_b_${work##*.}; ra=$work/router; rb=$work/peer
ja=no; jb=no; mounts=''; ends=''
footprint(){
  { ifconfig -l; jls -n name path|sort; mount -p|awk '{print $2}'|sort;
    ps -axo pid,comm|awk '$2=="softflowd"{print}'; stat -f '%d:%i:%z:%m' /var/db/pkg/local.sqlite;
    route -n get -inet default 2>/dev/null || :; pfctl -sr 2>/dev/null || :; } | sha256 -q
}
before=$(footprint)
cleanup(){
  code=$?; trap - EXIT HUP INT TERM; set +e
  if [ "$jb" = yes ];then [ "$(jls -j "$b" -n path)" = "path=$rb" ] && jail -f /dev/null -r "$b" || code=1;fi
  if [ "$ja" = yes ];then [ "$(jls -j "$a" -n path)" = "path=$ra" ] && jail -f /dev/null -r "$a" || code=1;fi
  for dev in $ends;do
    if ifconfig "$dev" >if 2>/dev/null;then grep -Fq "description: $a" if && ifconfig "$dev" destroy || code=1;fi
  done
  for p in $mounts; do umount "$p" || code=1; done
  after=$(footprint); echo "Host interfaces, VNETs, routes, PF, mounts, package DB & exporters: $before -> $after"
  test "$before" = "$after" || code=1
  exit "$code"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$ra" "$rb"
for base in "$ra" "$rb";do
  mkdir -p "$base/etc" "$base/dev" "$base/usr/local/bin" "$base/tmp" "$base/var/empty" "$base/var/run"
  for p in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share usr/local/lib;do
    if [ "$base" = "$ra" ] && [ "$mode" = product ] && [ "$p" = usr/bin ];then
      # All normal executables remain read-only. A private directory permits one launch-only fault below.
      mkdir -p "$base/usr/bin" "$base/usr/fixture-bin"
      mount -t nullfs -o ro /usr/bin "$base/usr/fixture-bin";mounts="$base/usr/fixture-bin $mounts"
      for executable in /usr/bin/*;do ln -s "/usr/fixture-bin/${executable##*/}" "$base/usr/bin/${executable##*/}";done
      continue
    fi
    mkdir -p "$base/$p"; mount -t nullfs -o ro "/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  chmod 0555 "$base/var/empty"
  mount -t devfs devfs "$base/dev"; mounts="$base/dev $mounts"
  devfs -m "$base/dev" rule -s 4 applyset; devfs -m "$base/dev" rule apply path 'bpf*' unhide
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\nnobody:*:65534:65534::0:0:nobody:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\nnobody:*:65534:\n' >"$base/etc/group"; pwd_mkdb -p -d "$base/etc" "$base/etc/master.passwd"
  cp /etc/protocols /etc/services "$base/etc"; printf 'hosts: files\n' >"$base/etc/nsswitch.conf"
  cp /var/run/ld-elf.so.hints "$base/var/run/"
  install -m 0555 "$(realpath /usr/local/bin/php)" "$base/usr/local/bin/php"

done
tar -xf softflowd.pkg -C "$ra" /usr/local/bin/softflowd /usr/local/bin/softflowctl 2>/dev/null
tar -xf tftp-hpa.pkg -C "$ra" /usr/local/libexec/in.tftpd 2>/dev/null
tar -xf node_exporter.pkg -C "$ra" /usr/local/bin/node_exporter 2>/dev/null
mkdir -p "$ra/usr/local/share" "$ra/usr/local/libexec" "$ra/tftpboot" "$ra/var/run/freesense-tftp"
chmod 0700 "$ra/var/run/freesense-tftp";chmod 0755 "$ra/tftpboot"
cp -R product/FreeSense "$ra/usr/local/";cp -R product/share/FreeSense "$ra/usr/local/share/"
install -m 0555 product/libexec/freesense-daemon-exec "$ra/usr/local/libexec/"
cp optional-launch.php "$ra/operator.php";cp optional-launch.php "$rb/operator.php"
jail -f /dev/null -c name="$a" host.hostname=router.launch.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=peer.launch.test path="$rb" persist vnet; jb=yes
for j in "$a" "$b";do jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up; jexec "$j" sysctl net.inet6.ip6.dad_count=0 >/dev/null;done
for i in 1;do
  edge=$(ifconfig epair create); other=${edge%a}b; ends="$ends $edge $other"
  ifconfig "$edge" description "$a"; ifconfig "$other" description "$a"
  ifconfig "$edge" vnet "$a"; ifconfig "$other" vnet "$b"
  case "$i" in 1) aa=$edge; ba=$other;net=192.0.2;; 2) ab=$edge;bb=$other;net=198.51.100;; 3) ac=$edge;bc=$other;net=203.0.113;; esac
  jexec "$a" ifconfig "$edge" inet "$net.1/24" up; jexec "$b" ifconfig "$other" inet "$net.2/24" up
  jexec "$a" ifconfig "$edge" inet6 -ifdisabled; jexec "$a" ifconfig "$edge" inet6 "2001:db8:$i::1/64" alias
  jexec "$b" ifconfig "$other" inet6 -ifdisabled; jexec "$b" ifconfig "$other" inet6 "2001:db8:$i::2/64" alias
done
for j in "$a" "$b";do
  if jexec "$j" route -n get -inet default >/dev/null 2>&1 || jexec "$j" route -n get -inet6 default >/dev/null 2>&1;then exit 1;fi
done
router(){ jexec "$a" "$@"; }
peer(){ jexec "$b" "$@"; }
form(){ router /usr/local/bin/php /operator.php "$1" "$aa"; }
printf 'FreeSense\000binary\r\noptional launcher\n' >"$ra/tftpboot/example.bin";chmod 0444 "$ra/tftpboot/example.bin"
peer /usr/local/bin/php /operator.php flow-export >"$rec/export.json" 2>&1 & collect=$!
for i in $(jot 30);do test -f "$rb/tmp/collector-ready" && break;sleep .05;done
if ! form parent >"$rec/started";then cat "$rec/started";[ ! -f "$ra/tmp/caller-descriptors" ] || cp "$ra/tmp/caller-descriptors" "$rec/caller-descriptors";exit 1;fi
cp "$ra/tmp/caller-descriptors" "$rec/caller-descriptors";cp "$ra/tmp/caller-fstat" "$rec/caller-fstat";router sockstat -46lq >"$rec/listeners"
if grep -Fq ':19422' "$rec/listeners";then exit 1;fi
router fstat /tmp/private-parent-file >"$rec/inherited-file-holders";test "$(awk 'NR>1{n++}END{print n+0}' "$rec/inherited-file-holders")" = 0
for service in tftp node-exporter softflowd;do
  case "$service" in softflowd) file=worker-1/native.pid;; *) file=child.pid;;esac
  pid=$(cat "$ra/var/run/freesense-$service/$file")
  router procstat -f "$pid" >"$rec/$service-descriptors"
  router ps -ww -o pid,ppid,uid,gid,command -p "$pid" >"$rec/$service-process"
  if grep -Eq '/tmp/private-parent-file|:19422' "$rec/$service-descriptors";then exit 1;fi
  awk '$3=="0"&&$NF=="/dev/null"{seen[0]=1}$3~/^[12]$/&&($4=="p"||$NF=="/dev/null"){seen[$3]=1}END{exit length(seen)!=3}' "$rec/$service-descriptors"
done
form scrape >"$rec/metrics"
printf 'binary\nget example.bin /tmp/transfer\nquit\n'|peer /usr/bin/timeout 5 /usr/bin/tftp 192.0.2.1 69 >"$rec/tftp" 2>&1
cmp "$rb/tmp/transfer" "$ra/tftpboot/example.bin";sha256 -q "$rb/tmp/transfer" >"$rec/transfer.sha256"
peer /sbin/ping -qc 6 -i .05 192.0.2.1 >"$rec/peer-traffic"
peer /usr/local/bin/php -r '$s=stream_socket_server("udp://192.0.2.2:32222",flags:STREAM_SERVER_BIND);for($i=0;$i<9000;$i++){stream_socket_sendto($s,str_repeat("F",180),0,"192.0.2.1:31234");if(($i%32)===0)usleep(600);}'
sock=/var/run/freesense-softflowd/worker-1/control.sock
for i in $(jot 30);do router /usr/local/bin/softflowctl -c "$sock" statistics >"$rec/flow-statistics";awk '/^Packets processed:/{if($3+0>0)ok=1}END{exit !ok}' "$rec/flow-statistics" && break;sleep .1;done
awk '/^Packets processed:/{if($3+0>0)ok=1}END{exit !ok}' "$rec/flow-statistics"
router /usr/local/bin/softflowctl -c "$sock" expire-all >"$rec/flow-expire"
peer /sbin/ping -qc 3 -i .05 192.0.2.1 >/dev/null
wait "$collect"
form stop >"$rec/stopped"
if router sockstat -46lq |grep -Eq ':19422|:19123|:69[[:space:]]';then exit 1;fi
echo 'Native TFTP transfer, Prometheus scrape, NetFlow export and isolated descriptors passed.'
