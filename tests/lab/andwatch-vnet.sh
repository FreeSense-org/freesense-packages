#!/bin/sh
# shellcheck disable=SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run a signed local-link observer and neighbor entirely inside two isolated FreeBSD VNETs.
set -eu
test "$#" = 2 && test "$1" = --private-andwatch-lab && test "$(id -u)" = 0 && test "$(uname -sm)" = 'FreeBSD amd64'
mode=$2; case "$mode" in shape|packets|product) ;; *) exit 64;; esac
work=$(pwd -P); case "$work" in /tmp/fs-andwatch-test.????????) ;; *) exit 64;; esac
rec=$work/receipts; test -d "$rec" && test ! -L "$rec" && test -f "$work/andwatch.pkg"
a=fsandw_a_${work##*.}; b=fsandw_b_${work##*.}; ra=$work/router; rb=$work/peer
ja=no; jb=no; mounts=''; ends=''
footprint(){
  { ifconfig -l; jls -n name path|sort; mount -p|awk '{print $2}'|sort;
    ps -axo pid,comm|awk '$2=="andwatchd"{print}'; stat -f '%d:%i:%z:%m' /var/db/pkg/local.sqlite;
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
  after=$(footprint); echo "Host interfaces, VNETs, routes, PF, mounts, package DB & ANDwatch daemons: $before -> $after"
  test "$before" = "$after" || code=1
  exit "$code"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$ra" "$rb"
for base in "$ra" "$rb";do
  mkdir -p "$base/etc" "$base/dev" "$base/usr/local/bin" "$base/tmp" "$base/var/empty" "$base/var/run"
  for p in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share usr/local/lib;do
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
mkdir -p "$ra/var/db/andwatch" "$ra/signed/lib"
for archive in *.pkg;do
  tar -tf "$archive" | awk '/^\/usr\/local\/lib\/lib[^\/]*\.so(\..*)?$/' >libraries
  tmp=$(mktemp -d "$work/local.XXXXXXXX")
  tar -xf "$archive" -C "$tmp" -T libraries 2>/dev/null
  if [ -d "$tmp/usr/local/lib" ];then cp -R "$tmp/usr/local/lib/." "$ra/signed/lib/";fi
done
tar -xf andwatch.pkg -C "$ra" /usr/local/bin/andwatchd /usr/local/bin/andwatch-query /usr/local/bin/andwatch-update-ma /usr/local/bin/andwatch-query-ma 2>/dev/null
tar -xf sqlite3.pkg -C "$ra" /usr/local/bin/sqlite3 2>/dev/null
if [ "$mode" = product ];then
  mkdir -p "$ra/cf/conf/freesense" "$ra/usr/local/sbin" "$ra/usr/local/share" "$ra/usr/local/www" "$ra/usr/local/etc/rc.d" "$ra/etc/defaults"
  chmod 0700 "$ra/cf/conf/freesense"
  cp -R product/FreeSense "$ra/usr/local/"; cp -R product/share/FreeSense "$ra/usr/local/share/"
  cp /etc/rc.subr "$ra/etc/"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/sbin/freesense-andwatch product/sbin/freesense-web "$ra/usr/local/sbin/"
  install -m 0555 product/etc/rc.d/freesense_andwatch "$ra/usr/local/etc/rc.d/"
  cp andwatch-operator.php "$ra/operator.php"
fi
jail -f /dev/null -c name="$a" host.hostname=router.andwatch.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=peer.andwatch.test path="$rb" persist vnet; jb=yes
for j in "$a" "$b";do jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up; jexec "$j" sysctl net.inet6.ip6.dad_count=0 >/dev/null;done
jexec "$a" ldconfig -elf /lib /usr/lib /signed/lib /usr/local/lib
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
bin=/usr/local/bin
dir=/var/db/andwatch/current
mkdir -m 0700 "$ra$dir" "$ra/var/db/andwatch/other" "$ra/var/run/andwatch-lab"
observe(){ jexec "$a" "$@"; }
for cmd in andwatchd andwatch-query andwatch-update-ma;do
  observe "$bin/$cmd" -h >"$rec/$cmd.help" 2>&1 || :
  observe ldd "$bin/$cmd" >"$rec/$cmd.ldd"
done
if observe "$bin/andwatch-update-ma" -D -L "$dir" >"$rec/offline-empty.log" 2>&1;then echo yes >"$rec/offline-empty-success";else echo no >"$rec/offline-empty-success";fi
ls -la "$ra$dir" >"$rec/empty-after-update"
observe "$bin/andwatch-query" -L "$dir" "$aa" >"$rec/empty-query" 2>&1 && empty=0 || empty=$?
echo "empty query exit $empty"
for filename in ma_l.csv ma_m.csv ma_s.csv;do
  case "$filename" in ma_l.csv) name=MA-L;code=589CFC;; ma_m.csv) name=MA-M;code=ABCDEF1;; ma_s.csv)name=MA-S;code=ABCDEF123;; esac
  printf 'Registry,Assignment,Organization Name,Organization Address\n%s,%s,Fixture Vendor,Fixture Site\n' "$name" "$code" >"$ra$dir/$filename"
  printf 'Registry,Assignment,Organization Name,Organization Address\n' >"$ra/var/db/andwatch/other/$filename"
done
observe "$bin/andwatch-update-ma" -D -L /var/db/andwatch/other >"$rec/offline-headers.log" 2>&1
observe "$bin/sqlite3" /var/db/andwatch/other/ma_db.sqlite 'select (select count(*) from ma_l),(select count(*) from ma_m),(select count(*) from ma_s),(select count(*) from ma_u);' >"$rec/offline-headers-counts"
observe "$bin/andwatch-update-ma" -D -L "$dir" >"$rec/offline-populated.log" 2>&1
ls -la "$ra$dir" >"$rec/after-offline-update"
observe "$bin/sqlite3" "$dir/ma_db.sqlite" '.schema' >"$rec/vendor-schema"
cat >"$ra/usr/local/bin/fixture-andwatch-event" <<'HOOK'
#!/bin/sh
# Synthetic local receipt only.
umask 077
printf 'argc=%s\n' "$#" >>/var/run/fixture-events
printf '<%s>\n' "$@" >>/var/run/fixture-events
HOOK
chmod 0555 "$ra/usr/local/bin/fixture-andwatch-event"
pidfile=/var/run/andwatch-lab/worker.pid
observe "$bin/andwatchd" -f -L "$dir" -p "$pidfile" -O 30 -n /usr/local/bin/fixture-andwatch-event "$aa" >"$rec/observer.log" 2>&1 &
pid=$!
for n in $(jot 60);do observe netstat --libxo json -B >"$rec/bpf.json";grep -Fq "$aa" "$rec/bpf.json" && break;sleep .05;done
if ! grep -Fq "$aa" "$rec/bpf.json";then cat "$rec/observer.log";exit 1;fi
{ observe ps -axo jid,pid,ppid,uid,gid,comm,args; observe procstat -b "$pid";observe procstat -c "$pid"; observe procstat -f "$pid";
  ls -la "$ra$dir" "$ra/var/run/andwatch-lab"; } >"$rec/identity"
observe arp -d 192.0.2.2 >/dev/null 2>&1 || :
observe ping -nq -c 1 -W 1000 192.0.2.2 >/dev/null
jexec "$b" ping -nq -c 1 -W 1000 192.0.2.1 >/dev/null
observe ndp -d 2001:db8:1::2 >/dev/null 2>&1 || :
observe ping -6 -nq -c 1 2001:db8:1::2 >/dev/null
jexec "$b" ping -6 -nq -c 1 2001:db8:1::1 >/dev/null
sleep 1
observe "$bin/andwatch-query" -L "$dir" "$aa" >"$rec/latest"
observe "$bin/andwatch-query" -4 -L "$dir" "$aa" >"$rec/ipv4"
observe "$bin/andwatch-query" -6 -L "$dir" "$aa" >"$rec/ipv6"
observe "$bin/andwatch-query" -a -L "$dir" "$aa" >"$rec/history"
ls -la "$ra$dir" >"$rec/after-observing"
[ ! -e "$ra/var/run/fixture-events" ] || cp "$ra/var/run/fixture-events" "$rec/events"
observe readelf -Ws "$bin/andwatchd"|grep -E 'execv|fork|system@|popen|posix_spawn' >"$rec/notify-imports"
if [ "$mode" != shape ];then
  observe "$bin/andwatchd" -f -L /var/db/andwatch/other -p /var/run/andwatch-lab/other.pid -O 14 -F 'arp' "$ab" >"$rec/other.log" 2>&1 & peerpid=$!
  for n in $(jot 80);do [ -f "$ra/var/db/andwatch/other/$ab.sqlite" ] && break; sleep .05;done
  jexec "$b" ping -nq -c 1 -W 1000 198.51.100.1 >/dev/null
  jexec "$b" ping -6 -nq -c 1 2001:db8:2::1 >/dev/null
  jexec "$b" ping -nq -c 1 -W 1000 203.0.113.1 >/dev/null
  # Replace the private peer adapter's locally owned identity. Its IPv4 address has exactly one owner throughout.
  old=$(jexec "$b" ifconfig "$ba" ether|awk '$1=="ether"{print $2}')
  jexec "$b" ifconfig "$ba" down
  jexec "$b" ifconfig "$ba" ether 02:00:5e:00:53:02
  jexec "$b" ifconfig "$ba" up
  for j in "$a" "$b";do
    if [ "$j" = "$a" ];then addr=192.0.2.2;else addr=192.0.2.1;fi
    jexec "$j" arp -d "$addr" >/dev/null 2>&1 || :
    jexec "$j" ping -nq -c 1 -W 1000 "$addr" >/dev/null
  done
  for n in $(jot 50);do
    observe "$bin/andwatch-query" -L "$dir" "$aa" 192.0.2.2 >"$rec/latest-peer"
    grep -Fq '02:00:5e:00:53:02' "$rec/latest-peer" && break;sleep .1
  done
  test "$(wc -l <"$rec/latest-peer" | xargs)" = 1 && grep -Fq '02:00:5e:00:53:02' "$rec/latest-peer"
  observe "$bin/andwatch-query" -a -L "$dir" "$aa" 192.0.2.2 >"$rec/history-peer"
  grep -Fq "$old" "$rec/history-peer" && grep -Fq '02:00:5e:00:53:02' "$rec/history-peer"
  observe "$bin/andwatch-query" -L /var/db/andwatch/other "$ab" >"$rec/other-observations"
  grep -Fq '198.51.100.2' "$rec/other-observations"
  if grep -Eq '2001:db8:2|203.0.113.2|192.0.2.2' "$rec/other-observations";then exit 1;fi
  observe "$bin/andwatch-query" -L "$dir" "$aa" >"$rec/selected-observations"
  if grep -Eq '198.51.100.2|203.0.113.2' "$rec/selected-observations";then exit 1;fi
  cp "$ra/var/run/fixture-events" "$rec/changed-events"
  observe kill -TERM "$peerpid" "$pid"; wait "$peerpid" || :; wait "$pid" || :
  observe "$bin/andwatch-query" -a -L "$dir" "$aa" 192.0.2.2 >"$rec/stopped-history"
  grep -Fq "$old" "$rec/stopped-history" && grep -Fq '02:00:5e:00:53:02' "$rec/stopped-history"
  ls -la "$ra/var/run/andwatch-lab" >"$rec/stopped-pidfiles"
fi
echo 'Native daemon and query characterized on two private neighbors.'
if [ "$mode" = product ];then
  form(){ observe /usr/local/bin/php -d display_errors=stderr /operator.php "$@"; }
  admin(){ observe /usr/local/sbin/freesense-andwatch "$@"; }
  db=/var/db/freesense-andwatch
  live=$ra/var/run/freesense-andwatch
  prv=/var/db/andwatch/other
  form init "$aa" "$ab" "$ac" >"$rec/php-version"
  observe "$bin/andwatchd" -f -s -L "$prv" -p /var/run/andwatch-lab/private.pid "$ac" >"$rec/independent.log" 2>&1 & independent=$!
  for n in $(jot 60);do [ -f "$ra$prv/$ac.sqlite" ] && break;sleep .05;done
  if ! initial=$(form http-setup);then form diagnose >&2;exit 1;fi
  admin status >"$rec/confirmed"
  lanpid=$(cat "$live/monitor-$aa/child.pid"); optpid=$(cat "$live/monitor-$ab/child.pid")
  admin apply "$initial" >"$rec/repeated"
  test "$lanpid" = "$(cat "$live/monitor-$aa/child.pid")" && test "$optpid" = "$(cat "$live/monitor-$ab/child.pid")"
  find "$ra/var/run" -name '*.pid' | sed "s|^$ra||" |sort >"$rec/native-pids"
  test "$(wc -l <"$rec/native-pids"|xargs)" = 3
  observe procstat -f "$lanpid" >"$rec/managed-fds"; observe netstat --libxo json -B >"$rec/managed-bpf.json"
  traffic(){
    for ip in 192.0.2 198.51.100 203.0.113;do
      observe arp -d "$ip.2" >/dev/null 2>&1 || :; jexec "$b" arp -d "$ip.1" >/dev/null 2>&1 || :
      jexec "$b" ping -nq -c 1 -W 1000 "$ip.1" >/dev/null;observe ping -nq -c 1 -W 1000 "$ip.2" >/dev/null
    done
    for num in 1 2 3;do
      observe ndp -d "2001:db8:$num::2" >/dev/null 2>&1 || :;jexec "$b" ndp -d "2001:db8:$num::1" >/dev/null 2>&1 || :
      jexec "$b" ping -6 -nq -c 1 "2001:db8:$num::1" >/dev/null; observe ping -6 -nq -c 1 "2001:db8:$num::2" >/dev/null
    done
  }
  traffic
  for n in $(jot 60);do observe "$bin/andwatch-query" -L "$db" "$aa" 192.0.2.2 >"$rec/product-before";grep -Fq '02:00:5e:00:53:02' "$rec/product-before" && break; sleep .08;done
  grep -Fq '02:00:5e:00:53:02' "$rec/product-before"
  jexec "$b" ifconfig "$ba" down; jexec "$b" ifconfig "$ba" ether "$old";jexec "$b" ifconfig "$ba" up
  traffic
  for n in $(jot 60);do observe "$bin/andwatch-query" -L "$db" "$aa" 192.0.2.2 >"$rec/product-latest";grep -Fq "$old" "$rec/product-latest" && break;sleep .08;done
  observe "$bin/andwatch-query" -a -L "$db" "$aa" 192.0.2.2 >"$rec/product-history"
  observe "$bin/andwatch-query" -L "$db" "$ab" >"$rec/product-opt"
  observe "$bin/andwatch-query" -6 -L "$db" "$aa" >"$rec/product-v6"
  grep -Fq '2001:db8:1::2' "$rec/product-v6"
  test ! -e "$ra$db/$ac.sqlite"
  form http-records "$old" 02:00:5e:00:53:02 >"$rec/http-records.json"
  echo 'Confirmed native and HTTP observations across three links.'
  bad=$(form save invalid)
  if admin apply "$bad" >"$rec/filter-refusal" 2>&1;then exit 1;fi
  admin status >"$rec/restored";cmp "$rec/confirmed" "$rec/restored"
  test "$lanpid" = "$(cat "$live/monitor-$aa/child.pid")";observe kill -0 "$independent"
  off=$(form save off);admin stop >"$rec/stop";mv "$live" "$ra/var/run/andwatch-lab/old-run"
  observe /usr/local/etc/rc.d/freesense_andwatch start >"$rec/boot"
  admin status >"$rec/replayed";cmp "$rec/confirmed" "$rec/replayed"
  observe ifconfig "$ab" down
  if admin start >"$rec/down-refused" 2>&1;then exit 1;fi
  if admin status >"$rec/withdrawn";then exit 1;fi
  grep -q '"stopped"' "$rec/withdrawn";observe kill -0 "$independent"
  observe ifconfig "$ab" up;admin start >"$rec/link-restored"
  admin apply "$off" >"$rec/disabled";grep -q '"disabled"' "$rec/disabled"
  form http-records "$old" 02:00:5e:00:53:02 >"$rec/disabled-http.json"
  observe kill -0 "$independent";observe kill -TERM "$independent";wait "$independent" || :
  echo 'Confirmed native rollback, rc cold replay, link loss and disabled history; independent observer preserved.'
fi
