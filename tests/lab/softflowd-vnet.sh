#!/bin/sh
# shellcheck disable=SC2034,SC2086
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run a signed collector and exporter entirely inside two isolated FreeBSD VNETs.
set -eu
test "$#" = 2 && test "$1" = --private-flow-lab && test "$(id -u)" = 0 && test "$(uname -sm)" = 'FreeBSD amd64'
mode=$2; case "$mode" in shape|packets|product) ;; *) exit 64;; esac
work=$(pwd -P); case "$work" in /tmp/fs-flow-test.????????) ;; *) exit 64;; esac
rec=$work/receipts; test -d "$rec" && test ! -L "$rec" && test -f "$work/softflowd.pkg"
a=fsflow_a_${work##*.}; b=fsflow_b_${work##*.}; ra=$work/router; rb=$work/peer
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
  cp softflowd-traffic.php "$base/traffic.php"
done
tar -xf softflowd.pkg -C "$ra" /usr/local/bin/softflowd /usr/local/bin/softflowctl 2>/dev/null
if [ "$mode" = product ];then
  mkdir -p "$ra/cf/conf/freesense" "$ra/usr/local/sbin" "$ra/usr/local/share" "$ra/usr/local/www" "$ra/usr/local/etc/rc.d" "$ra/etc/defaults"
  chmod 0700 "$ra/cf/conf/freesense"
  cp -R product/FreeSense "$ra/usr/local/"; cp -R product/share/FreeSense "$ra/usr/local/share/"
  cp /etc/rc.subr "$ra/etc/"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/sbin/freesense-softflowd product/sbin/freesense-web "$ra/usr/local/sbin/"
  install -m 0555 product/etc/rc.d/freesense_softflowd "$ra/usr/local/etc/rc.d/"
  cp softflowd-operator.php "$ra/operator.php"
fi
jail -f /dev/null -c name="$a" host.hostname=router.flow.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=peer.flow.test path="$rb" persist vnet; jb=yes
for j in "$a" "$b";do jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up; jexec "$j" sysctl net.inet6.ip6.dad_count=0 >/dev/null;done
for i in 1 2 3;do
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
printf '%s %s %s %s %s %s\n' "$aa" "$ba" "$ab" "$bb" "$ac" "$bc" >"$rec/links"
daemon=/usr/local/bin/softflowd; tool=/usr/local/bin/softflowctl
base=/var/run/freesense-softflowd; mkdir -m 0700 "$ra$base" "$ra$base/worker-1"
sock=$base/worker-1/control.sock; nativepid=$base/worker-1/native.pid
jexec "$a" "$daemon" -h >"$rec/flags" 2>&1 || :
jexec "$a" "$tool" -h >"$rec/control-usage" 2>&1 || :
start_native(){
  jexec "$a" "$daemon" -d -i "1:$aa" -n '203.0.113.2:2055' -m 512 -t expint=1 -t udp=5 -v 5 -T full -p "$nativepid" -c "$sock" >"$rec/daemon.log" 2>&1 &
  pid=$!
  for n in $(jot 60);do jexec "$a" "$tool" -c "$sock" statistics >"$rec/stats" 2>/dev/null && return; sleep .05;done
  cat "$rec/daemon.log";return 1
}
admin(){ jexec "$a" /usr/local/sbin/freesense-softflowd "$@"; }
form(){ jexec "$a" /usr/local/bin/php -d display_errors=stderr /operator.php "$@"; }
if [ "$mode" = product ];then
  form init "$aa" "$ab" "$ac"
  jexec "$a" netstat --libxo json -B >"$rec/initial-bpf.json"
  if ! original=$(form http);then
    admin draft >"$rec/failed-draft.json"
    token=$(jexec "$a" /usr/local/bin/php -r 'require "/usr/local/FreeSense/autoload.php"; echo FreeSense\Packages\Softflowd\Settings::snapshot((new FreeSense\Config\ConfigurationStore("/cf/conf/freesense"))->document())["revision"];')
    admin apply "$token" >"$rec/failed-apply" 2>&1 || :
    form diagnose >"$rec/failed-chain" 2>&1
    jexec "$a" sockstat --libxo json -ul >"$rec/failed-sockets"
    jexec "$a" find "$base" -ls >"$rec/failed-files"
    echo 'CLI diagnostic:';cat "$rec/failed-chain"; exit 1
  fi
  printf '%s\n' "$original" >"$rec/http-approved"
  pid=$(cat "$ra$nativepid"); b_pid=$(cat "$ra$base/worker-2/native.pid")
  admin apply "$original" >"$rec/idempotent.json"
  test "$pid" = "$(cat "$ra$nativepid")" && test "$b_pid" = "$(cat "$ra$base/worker-2/native.pid")"
else start_native;fi
{ jexec "$a" ps -axo jid,pid,ppid,uid,gid,comm,args; jexec "$a" procstat -b "$pid";jexec "$a" procstat -c "$pid";
  jexec "$a" stat -f '%N uid=%u gid=%g mode=%Sp inode=%i' "$sock";jexec "$a" ls -la "$base/worker-1"; } >"$rec/identity"
jexec "$a" sockstat --libxo json -ul >"$rec/sockets.json"
jexec "$a" netstat -B >"$rec/bpf.txt"; jexec "$a" netstat --libxo json -B >"$rec/bpf.json"
jexec "$a" "$tool" -c "$sock" timeouts >"$rec/timeouts"
if [ "$mode" = shape ];then
  jexec "$a" "$tool" -c "$sock" shutdown >"$rec/shutdown"; wait "$pid" || :; jexec "$a" ls -la "$base/worker-1" >"$rec/after-shutdown"
  jexec "$a" "$daemon" -i "1:$aa" -n '203.0.113.2:2055' -v 5 -T full -p "$nativepid" -c "$sock"
  for n in $(jot 60);do jexec "$a" "$tool" -c "$sock" statistics >"$rec/background-stats" 2>/dev/null && break; sleep .05;done
  pid=$(cat "$ra$nativepid")
  { jexec "$a" ps -p "$pid" -o pid,ppid,uid,euid,gid,args; jexec "$a" procstat -b "$pid"; jexec "$a" procstat -c "$pid";
    jexec "$a" procstat -f "$pid"; jexec "$a" stat -f '%N uid=%u gid=%g mode=%Sp inode=%i' "$sock" "$nativepid";
    if jexec "$a" lockf -kns -t 0 "$nativepid" true;then echo 'native PID file flock acquired';else echo 'native PID file flock busy';fi; } >"$rec/background-identity" 2>&1
  jexec "$a" sockstat --libxo json -ul >"$rec/background-sockets.json"; jexec "$a" netstat --libxo json -B >"$rec/background-bpf.json"
  jexec "$a" "$tool" -c "$sock" shutdown >"$rec/background-shutdown"
  for n in $(jot 50);do jexec "$a" procstat -b "$pid" 2>/dev/null|grep -Fq "/usr/local/bin/softflowd" || break; sleep .05;done
  jexec "$a" ls -la "$base/worker-1" >"$rec/background-after-shutdown"
  echo 'Native softflowd executable, capture, control socket, timers and shutdown characterized.';exit
fi
collector(){
  rm -f "$rb/tmp/ready" "$rb/tmp/finish" "$rb/tmp/exports"
  jexec "$b" /usr/local/bin/php /traffic.php collect "$1" >"$rec/collector-$2.log" 2>&1 & reader=$!
  for n in $(jot 70);do [ -f "$rb/tmp/ready" ] && return; sleep .05; done
  cat "$rec/collector-$2.log";return 1
}
finish_collector(){
  touch "$rb/tmp/finish";wait "$reader"
  test -s "$rb/tmp/exports"; cp "$rb/tmp/exports" "$rec/$1.bin"
}
send(){ jexec "$b" /usr/local/bin/php /traffic.php send "$1" "$2" "$3"; }
ctl(){ jexec "$a" "$tool" -c "$base/worker-$1/control.sock" "$2"; }
collector 4 v5
s2=$base/worker-2/control.sock
if [ "$mode" != product ];then
  mkdir -m 0700 "$ra$base/worker-2"
  jexec "$a" "$daemon" -d -i "2:$ab" -n '203.0.113.2:2055' -v 5 -T full -t udp=5 -c "$s2" >"$rec/second.log" 2>&1 & second=$!
fi
for n in $(jot 40);do ctl 2 statistics >"$rec/second-stats" 2>/dev/null && break; sleep .05;done
send 192.0.2.1 31001 1; sleep 1.5
ctl 1 statistics >"$rec/single-packet-after-1500ms"; ctl 1 dump-flows >"$rec/initial-dump"
send 192.0.2.1 31001 10000; send 198.51.100.1 31002 10000;send 203.0.113.1 31003 1500
jexec "$a" netstat --libxo json -B >"$rec/active-bpf.json"
ctl 1 dump-flows >"$rec/first-dump";ctl 2 dump-flows >"$rec/second-dump"
ctl 1 expire-all >"$rec/expire";ctl 2 expire-all >>"$rec/expire"
for n in $(jot 50);do [ -s "$rb/tmp/exports" ] && break; sleep .05;done
ctl 1 statistics >"$rec/first-stats";ctl 2 statistics >"$rec/second-final-stats"
ctl 1 stop-gather >"$rec/stop-gather";grep -qi 'collection' "$rec/stop-gather"
ctl 1 statistics >"$rec/paused-before"
send 192.0.2.1 31101 10000
ctl 1 statistics >"$rec/paused-after"
before_count=$(awk '/^Packets processed:/ {print $3}' "$rec/paused-before")
after_count=$(awk '/^Packets processed:/ {print $3}' "$rec/paused-after")
test -n "$before_count" && test "$before_count" = "$after_count"
ctl 1 start-gather >"$rec/start-gather";grep -qi 'collection' "$rec/start-gather"
send 192.0.2.1 31102 10000
ctl 1 statistics >"$rec/resumed";resumed_count=$(awk '/^Packets processed:/ {print $3}' "$rec/resumed");test "$resumed_count" -gt "$after_count"
ctl 1 dump-flows >"$rec/before-delete";grep -q '31102' "$rec/before-delete"
ctl 1 delete-all >"$rec/delete-all"
ctl 1 dump-flows >"$rec/after-delete"; if grep -q '31102' "$rec/after-delete";then exit 1;fi
if [ "$mode" = product ];then
  ctl 2 shutdown >"$rec/drop-second"
  for n in $(jot 30);do jexec "$a" procstat -b "$b_pid" 2>/dev/null | grep -Fq '/usr/local/bin/softflowd' || break;sleep .05;done
  admin status >"$rec/partial-status" 2>&1 && exit 1
  admin start >"$rec/repaired.json"
  test "$(cat "$ra$nativepid")" = "$pid" && test "$(cat "$ra$base/worker-2/native.pid")" != "$b_pid"
  changed=$(form save alternate)
  # Fault only version-5 collector :2056 on the second approved link, after the first real exporter switched.
  rm "$ra/usr/bin/timeout"
  cat >"$ra/usr/bin/timeout" <<'FAULT'
#!/bin/sh
case " $* " in
  *" /usr/local/bin/softflowd -i 2:"*" -n 203.0.113.2:2056 "*)
    /usr/bin/procstat -c "$(cat /var/run/freesense-softflowd/worker-1/native.pid)" > /tmp/first-switched
    exit 70 ;;
esac
exec /usr/fixture-bin/timeout "$@"
FAULT
  chmod 0555 "$ra/usr/bin/timeout"
  admin apply "$changed" >"$rec/partial-apply-refused" 2>&1 && exit 1
  cp "$ra/tmp/first-switched" "$rec/first-switched"
  grep -Fq '203.0.113.2:2056' "$rec/first-switched"
  rm "$ra/usr/bin/timeout";ln -s /usr/fixture-bin/timeout "$ra/usr/bin/timeout"
  admin status >"$rec/restored-pair.json";grep -Fq "$original" "$rec/restored-pair.json"
  for slot in 1 2;do
    own=$(cat "$ra$base/worker-$slot/native.pid"); jexec "$a" procstat -c "$own" >"$rec/restored-worker-$slot"
    grep -Fq '203.0.113.2:2055' "$rec/restored-worker-$slot";ctl "$slot" statistics >/dev/null
  done
  pending=$(form save 10)
  admin apply "$original" >"$rec/stale-refused" 2>&1 && exit 1
  admin stop >"$rec/stopped.json"
  mv "$ra$base" "$ra/var/run/previous-softflowd"
  jexec "$a" /usr/local/etc/rc.d/freesense_softflowd start >"$rec/cold-replay.json"
  grep -Fq "$original" "$rec/cold-replay.json";test -S "$ra$s2"
  # A distinct exporter may run on an unrelated link. Adding it on a selected link must refuse before replacing the pair.
  mkdir -m 0700 "$ra/var/run/foreign-flow"
  ff=/var/run/foreign-flow; jexec "$a" "$daemon" -i "12:$aa" -v 5 -n '203.0.113.2:2099' -p "$ff/native.pid" -c "$ff/control.sock"
  for n in $(jot 30);do jexec "$a" "$tool" -c "$ff/control.sock" statistics >"$rec/foreign-before" 2>/dev/null && break;sleep .05;done
  previous=$(cat "$ra$nativepid"); second_old=$(cat "$ra$base/worker-2/native.pid")
  admin apply "$pending" >"$rec/foreign-refused" 2>&1 && exit 1
  grep -Fq 'Another flow exporter already captures' "$rec/foreign-refused"
  test "$(cat "$ra$nativepid")" = "$previous" && test "$(cat "$ra$base/worker-2/native.pid")" = "$second_old"
  jexec "$a" "$tool" -c "$ff/control.sock" statistics >"$rec/foreign-after"
  jexec "$a" "$tool" -c "$ff/control.sock" shutdown >/dev/null
  jexec "$a" ifconfig "$ab" down
  admin start >"$rec/down-refused" 2>&1 && exit 1
  admin status >"$rec/withdrawn.json" && exit 1
  grep -Fq '"running":false' "$rec/withdrawn.json"
  jexec "$a" ifconfig "$ab" up;admin start >"$rec/restored.json";grep -Fq "$original" "$rec/restored.json"
  admin stop >"$rec/format-stop.json"
else
  ctl 2 shutdown >"$rec/second-stop"; wait "$second" || :
  ctl 1 shutdown >"$rec/first-stop"; wait "$pid" || :
fi
finish_collector v5
# Exercise each remaining historical export formatter on its real native transport.
for v in 1 9 10 psamp;do
  case "$v" in
    1) fam=4; dst='203.0.113.2:2055'; extra='';;
    9) fam=4; dst='203.0.113.2:2055'; extra='';;
    10) fam=6; dst='[2001:db8:3::2]:2055'; extra='-b -A milli';;
    psamp) fam=4; dst='203.0.113.2:2055'; extra='';;
  esac
  collector "$fam" "$v"
  if [ "$mode" = product ];then
    reviewed=$(form save "$v"); admin apply "$reviewed" >"$rec/status-$v.json";grep -Fq '"running":true' "$rec/status-$v.json"
  else
    jexec "$a" "$daemon" -d -i "1:$aa" -n "$dst" -v "$v" -T full $extra -c "$sock" >"$rec/native-$v.log" 2>&1 & pid=$!
  fi
  for n in $(jot 50);do ctl 1 statistics >/dev/null 2>&1 && break; sleep .05;done
  if [ "$v" = 9 ];then ctl 1 send-template >"$rec/send-template";fi
  if [ "$v" = 10 ];then send '[2001:db8:1::1]' 31011 10000; fi
  send 192.0.2.1 31001 10000
  ctl 1 expire-all >"$rec/expire-$v"
  sleep .35
  ctl 1 statistics >"$rec/final-stats-$v"
  if [ "$mode" = product ];then admin stop >"$rec/stop-$v.json";else ctl 1 shutdown >/dev/null;wait "$pid" || :;fi
  finish_collector "v$v"
done
if [ "$mode" = product ];then
  disabled=$(form save off);admin apply "$disabled" >"$rec/disabled.json";grep -Fq '"state":"disabled"' "$rec/disabled.json"
  test ! -e "$ra$sock" && test ! -e "$ra$nativepid"
fi
echo 'Verified real native v1, v5, v9, IPFIX v10 and PSAMP packet delivery plus per-worker controls.'
