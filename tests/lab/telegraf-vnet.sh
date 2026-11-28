#!/bin/sh
# shellcheck disable=SC2016,SC2034,SC2043,SC2086
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run a signed collector and exporter entirely inside two isolated FreeBSD VNETs.
set -eu
test "$#" = 2;test "$1" = --private-telemetry-lab;test "$(id -u)" = 0;test "$(uname -sm)" = 'FreeBSD amd64'
exec 3>&1
mode=$2;case "$mode" in shape|plugins|product) ;; *) exit 64;;esac
work=$(pwd -P); case "$work" in /tmp/fs-telemetry-test.????????) ;; *) exit 64;; esac
rec=$work/receipts; test -d "$rec" && test ! -L "$rec" && test -f "$work/telegraf.pkg"
a=fstel_a_${work##*.}; b=fstel_b_${work##*.}; ra=$work/router; rb=$work/peer
ja=no; jb=no; mounts=''; ends=''
footprint(){
  { ifconfig -l; jls -n name path|sort; mount -p|awk '{print $2}'|sort;
    ps -axo pid,comm|awk '$2=="telegraf"{print}'; stat -f '%d:%i:%z:%m' /var/db/pkg/local.sqlite;
    route -n get -inet default 2>/dev/null || :; pfctl -sr 2>/dev/null || :; } | sha256 -q
}
before=$(footprint)
cleanup(){
  code=$?; trap - EXIT HUP INT TERM; set +e
  removed=no
  if [ "$ja" = yes ] && [ "$(jls -j "$a" -n path)" = "path=$ra" ];then
    for dev in $ends;do
      if jexec "$a" ifconfig "$dev" >if 2>/dev/null && grep -Fxq "	description: $a" if;then
        if jexec "$a" ifconfig "$dev" destroy >/dev/null 2>&1;then removed=yes;echo 'Destroyed the recorded link in its private VNET.' >&3;fi
      fi
    done
  fi
  if [ "$jb" = yes ];then [ "$(jls -j "$b" -n path)" = "path=$rb" ] && jail -f /dev/null -r "$b" || code=1;fi
  if [ "$ja" = yes ];then [ "$(jls -j "$a" -n path)" = "path=$ra" ] && jail -f /dev/null -r "$a" || code=1;fi
  if [ -n "$ends" ] && [ "$removed" != yes ];then
    for n in $(jot 300);do
      for dev in $ends;do
        if ifconfig "$dev" >if 2>/dev/null && grep -Fxq "	description: $a" if;then
          if ifconfig "$dev" destroy;then removed=yes;echo 'Destroyed the recorded link after VNET detach.' >&3;break;fi
        fi
      done
      [ "$removed" = yes ] && break
      sleep .2
    done
    [ "$removed" = yes ] || code=1
  fi
  for p in $mounts; do umount "$p" || code=1; done
  after=$(footprint); echo "Host interfaces, VNETs, routes, PF, mounts, package DB and telemetry processes: $before -> $after" >&3
  test "$before" = "$after" || code=1
  exit "$code"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$ra" "$rb"
native=$work/native;mkdir -p "$native/usr/local/lib"
install -m 0555 "$(realpath /usr/local/lib/libpcre2-8.so.0)" "$native/usr/local/lib/libpcre2-8.so.0"
install -m 0555 "$(realpath /usr/local/lib/libxml2.so.16)" "$native/usr/local/lib/libxml2.so.16"
if [ "$mode" = product ];then
  for pkg in curl-deps/*.pkg;do
    tar -tf "$pkg" |awk '/^\/usr\/local\/lib\/lib[^\/]*\.so(\..*)?$/ || /^\/usr\/local\/bin\/curl$/' >members
    [ ! -s members ] || tar -xf "$pkg" -C "$native" -T members 2>/dev/null
  done
fi
for base in "$ra" "$rb";do
  mkdir -p "$base/etc" "$base/dev" "$base/usr/local/bin" "$base/tmp" "$base/var/empty" "$base/var/run"
  for p in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share;do
    mkdir -p "$base/$p"; mount -t nullfs -o ro "/$p" "$base/$p"; mounts="$base/$p $mounts"
  done
  mkdir -p "$base/usr/local/lib";mount -t nullfs -o ro "$native/usr/local/lib" "$base/usr/local/lib";mounts="$base/usr/local/lib $mounts"
  chmod 0555 "$base/var/empty"
  mount -t devfs devfs "$base/dev"; mounts="$base/dev $mounts"
  devfs -m "$base/dev" rule -s 4 applyset; devfs -m "$base/dev" rule apply path 'bpf*' unhide
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\ntelegraf:*:884:884::0:0:Telegraf:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\ntelegraf:*:884:\n' >"$base/etc/group"; pwd_mkdb -p -d "$base/etc" "$base/etc/master.passwd"
  cp /etc/protocols /etc/services "$base/etc"; printf 'hosts: files\n' >"$base/etc/nsswitch.conf"
  cp /var/run/ld-elf.so.hints "$base/var/run/"
  install -m 0555 "$(realpath /usr/local/bin/php)" "$base/usr/local/bin/php"

done
tar -xf telegraf.pkg -C "$ra" /usr/local/bin/telegraf 2>/dev/null
tar -xf lsof.pkg -C "$ra" /usr/local/sbin/lsof 2>/dev/null
tar -xf socat.pkg -C "$rb" /usr/local/bin/socat 2>/dev/null
if [ "$mode" = product ];then install -m 0555 "$native/usr/local/bin/curl" "$ra/usr/local/bin/curl";fi
mkdir -p "$ra/etc/ssl" "$ra/cfg" "$ra/var/log" "$rb/certs"
chmod 0700 "$ra/cfg" "$rb/certs"
for side in "$ra" "$rb";do cp telegraf-collector.php "$side/collector.php";done
cp /etc/services /etc/protocols "$ra/etc";printf 'hosts: files
' >"$ra/etc/nsswitch.conf"
printf '127.0.0.1 localhost
192.0.2.2 collector.telemetry.test elsewhere.telemetry.test
' >"$ra/etc/hosts"
jail -f /dev/null -c name="$a" host.hostname=router.telemetry.test path="$ra" persist vnet allow.mlock; ja=yes
jail -f /dev/null -c name="$b" host.hostname=peer.telemetry.test path="$rb" persist vnet; jb=yes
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
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -keyout "$work/ca.key" -out "$ra/etc/ssl/cert.pem" -subj /CN=private-telemetry-root >/dev/null 2>&1
chmod 0444 "$ra/etc/ssl/cert.pem"
mkdir -p "$ra/etc/ssl/certs";chmod 0755 "$ra/etc/ssl/certs"
hash=$(openssl x509 -in "$ra/etc/ssl/cert.pem" -noout -subject_hash);ln -s ../cert.pem "$ra/etc/ssl/certs/$hash.0"
for name in collector other;do
  openssl req -new -newkey rsa:2048 -nodes -sha256 -keyout "$rb/certs/$name.key" -out "$work/$name.csr" -subj "/CN=$name.telemetry.test" >/dev/null 2>&1
  if [ "$name" = collector ];then hosts='DNS:collector.telemetry.test,DNS:elsewhere.telemetry.test';else hosts=DNS:other.telemetry.test;fi
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$hosts" >"$work/extension"
  openssl x509 -req -in "$work/$name.csr" -CA "$ra/etc/ssl/cert.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -sha256 -extfile "$work/extension" -out "$rb/certs/$name.crt" >/dev/null 2>&1
done
router /usr/local/bin/php /collector.php generate;cp "$ra/tmp/metrics-fixture-secret" "$rb/tmp/metrics-fixture-secret"
router /usr/local/bin/telegraf version >"$rec/version"
router /usr/bin/id telegraf >"$rec/account"
start_receiver(){
  rm -f "$rb/tmp/$1-ready" "$rb/tmp/$1-stop" "$rb/tmp/$1-live" "$rb/tmp/$1.json"
  peer /usr/local/bin/php -d display_errors=stderr -d zend.exception_ignore_args=1 /collector.php collect "$1" >"$work/receiver-$1" 2>&1 &
  receiver=$!
  for n in $(jot 50);do test -f "$rb/tmp/$1-ready" && return;sleep .05;done;return 1
}
finish_receiver(){ touch "$rb/tmp/$1-stop";wait "$2";cp "$rb/tmp/$1.json" "$rec/$3.json"; }
if [ "$mode" = plugins ];then
  for output in http exec;do
    router /usr/local/bin/telegraf --usage "$output" | awk '/^\[\[outputs\./ || /^[[:space:]#]*[a-z][a-z_]+[[:space:]]*=/ {sub(/=.*/,"");print}' >"$rec/output-$output-fields"
  done
  peer /usr/local/bin/php -r '$s=stream_socket_server("tcp://192.0.2.2:18081");$c=stream_socket_accept($s,6);if (!$c)exit(1);fwrite($c,"ok\n");sleep(15);' >"$work/tcp-server" 2>&1 & hold=$!
  router /usr/sbin/chroot -u telegraf -g telegraf -G telegraf / /usr/local/bin/php -r 'for($i=0;$i<20;++$i){$c=@stream_socket_client("tcp://192.0.2.2:18081");if($c)break;usleep(50000);}if(!$c||fgets($c)!=="ok\n")exit(1);echo "connected\n";flush();sleep(13);' >"$work/tcp-client" 2>&1 & client=$!
  for n in $(jot 50);do grep -qx connected "$work/tcp-client" && break;sleep .04;done;grep -qx connected "$work/tcp-client"
  router sockstat -4cq|awk '$5=="tcp4" && $7=="192.0.2.2:18081"{n++}END{print n+0;exit(n!=1)}' >"$rec/established"
  for input in netstat pf kernel;do
    printf '[[inputs.%s]]\n[[outputs.file]]\nfiles=["/dev/null"]\n' "$input" >"$ra/tmp/plugin.conf";chmod 0444 "$ra/tmp/plugin.conf"
    if router /usr/sbin/chroot -u telegraf -g telegraf -G telegraf / /usr/bin/env PATH=/sbin:/bin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin /usr/bin/timeout -f 5 /usr/local/bin/telegraf --test --debug --config /tmp/plugin.conf >"$work/plugin-test" 2>&1;then code=0;else code=$?;fi
    printf '%s exit=%s\n' "$input" "$code" >>"$rec/plugin-results"
    awk '/^> /{n++}END{print "samples=" n+0}' "$work/plugin-test" >>"$rec/plugin-results"
    grep -E ' [WE]! \[inputs\.' "$work/plugin-test" |cut -c 1-300 >>"$rec/plugin-results" || :
    if [ "$input" = netstat ];then grep -Eq '^> netstat[, ].*tcp_established=[1-9][0-9]*i' "$work/plugin-test" && echo 'Visible established TCP connection counted.' >>"$rec/plugin-results" || :;fi
  done
  wait "$client";wait "$hold"
fi
if [ "$mode" = shape ];then
  router /usr/local/bin/php /collector.php config valid
  start_receiver ok;original=$receiver
  for pair in 'file /cfg/metrics.conf' 'dash -' 'fd /dev/fd/0' 'stdin /dev/stdin';do
    set -- $pair;name=$1;path=$2
    if router /bin/sh -c 'exec /usr/sbin/chroot -u telegraf -g telegraf / /usr/bin/timeout -f 5 /usr/local/bin/telegraf config check --config "$1" </cfg/metrics.conf' sh "$path" >"$work/check" 2>&1;then result=0;else result=$?;fi
    printf '%s %s\n' "$name" "$result" >>"$rec/private-config-inputs"
    if [ "$result" != 0 ];then grep -Eio 'permission denied|no such file or directory|not a valid file|no outputs|no inputs|unknown scheme|not a directory' "$work/check" | head -3 >>"$rec/private-config-inputs" || :;fi
  done
  if ! router /usr/bin/timeout -f -s QUIT -k 1 5 /usr/local/bin/telegraf config check --config /cfg/metrics.conf >"$work/check" 2>&1; then
    awk '/^goroutine 1 /{p=1;next} /^goroutine/{p=0} p&&/^[^[:space:]]/ {s=$0;sub(/\(.*/,"",s);print s}' "$work/check" |head -32 >"$rec/check-stack"
  fi
  if ! router /usr/bin/timeout -f -s QUIT -k 1 6 /usr/local/bin/telegraf --test --config /cfg/metrics.conf >"$work/dryrun" 2>&1;then
    awk '/^goroutine 1 /{p=1;next} /^goroutine/{p=0} p&&/^[^[:space:]]/ {s=$0;sub(/\(.*/,"",s);print s}' "$work/dryrun" |head -32 >"$rec/test-stack"
  fi
  grep -Eq '^> mem[, ]' "$work/dryrun";finish_receiver ok "$original" dryrun-collector
  router /usr/local/bin/php /collector.php config invalid
  if router /usr/local/bin/telegraf config check --config /cfg/metrics.conf >"$work/invalid" 2>&1;then exit 1;fi
  router /usr/local/bin/php /collector.php config valid
  # The private paired receiver reports counters only. The exporter sees the private CA through its own OS trust store.
  chmod 0710 "$ra/cfg";chgrp 884 "$ra/cfg";chmod 0640 "$ra/cfg/metrics.conf";chgrp 884 "$ra/cfg/metrics.conf"
  emit(){ router /usr/sbin/chroot -u telegraf -g telegraf / /usr/bin/timeout -f 8 /usr/local/bin/telegraf --once --config /cfg/metrics.conf >"$work/emit" 2>&1; }
  for which in ok wrong-cert;do
    start_receiver "$which";original=$receiver
    start_receiver target;target=$receiver
    if emit;then code=0;else code=$?;fi
    printf '%s %s\n' "$which" "$code" >>"$rec/outputs"
    grep -Eio 'unknown authority|certificate is valid for|connection refused|failed to verify certificate|permission denied|no such host|certificate signed by unknown authority' "$work/emit" |head -3 >"$rec/$which-errors" || :
    finish_receiver "$which" "$original" "$which";finish_receiver target "$target" "$which-target"
  done
  for input in cpu disk diskio kernel mem net processes swap system pf netstat;do
    printf '[agent]\nomit_hostname=true\n[[inputs.%s]]\n[[outputs.file]]\nfiles=["/dev/null"]\n' "$input" >"$ra/tmp/plugin.conf";chmod 0444 "$ra/tmp/plugin.conf"
    if router /usr/sbin/chroot -u telegraf -g telegraf -G telegraf / /usr/bin/timeout -f -k 1 5 /usr/local/bin/telegraf config check --config /tmp/plugin.conf >"$work/plugin-check" 2>&1;then accepted=0;else accepted=$?;fi
    if router /usr/sbin/chroot -u telegraf -g telegraf -G telegraf / /usr/bin/timeout -f -k 1 5 /usr/local/bin/telegraf --test --config /tmp/plugin.conf >"$work/plugin-test" 2>&1;then tested=0;else tested=$?;fi
    samples=$(awk '/^> /{n++}END{print n+0}' "$work/plugin-test")
    printf '%s %s %s %s\n' "$input" "$accepted" "$tested" "$samples" >>"$rec/input-samples"
  done
  echo 'Stock offline validation, private config input modes and bounded HTTPS redirect observations completed.'
fi
if [ "$mode" = product ];then
  mkdir -p "$ra/cf/conf/freesense" "$ra/usr/local/sbin" "$ra/usr/local/share" "$ra/usr/local/libexec" "$ra/usr/local/etc/rc.d" "$ra/usr/local/www" "$ra/etc/defaults"
  chmod 0700 "$ra/cf/conf/freesense"
  cp -R product/FreeSense "$ra/usr/local/"
  find "$ra/usr/local/FreeSense" -type d -exec chmod 0755 '{}' +
  find "$ra/usr/local/FreeSense" -type f -exec chmod 0444 '{}' +
  cp -R product/share/FreeSense "$ra/usr/local/share/"
  install -m 0555 product/sbin/freesense-web product/sbin/freesense-telegraf "$ra/usr/local/sbin/"
  install -m 0555 product/libexec/freesense-daemon-exec "$ra/usr/local/libexec/"
  chmod 0755 "$ra/usr/local/libexec";install -m 0555 product/libexec/freesense-telegraf-write "$ra/usr/local/libexec/"
  install -m 0555 product/etc/rc.d/freesense_telegraf "$ra/usr/local/etc/rc.d/"
  cp /etc/rc.subr /etc/netconfig "$ra/etc/";cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  cp telegraf-operator.php restarting-observer.php daemon-descriptors.php "$ra/"
  web(){ router /usr/local/bin/php -d zend.exception_ignore_args=1 /telegraf-operator.php "$@"; }
  cli(){ router /usr/local/sbin/freesense-telegraf "$@"; }
  await_metrics(){
    for n in $(jot 80);do
      if [ -f "$rb/tmp/$1-live" ] && router /usr/local/bin/php -r 'exit((json_decode($argv[1],true)["metrics"]??0)>(int)$argv[2]?0:1);' "$(cat "$rb/tmp/$1-live")" "$2";then return;fi
      sleep .1
    done;return 1
  }
  web init >"$rec/php"
  router /usr/local/bin/php /daemon-descriptors.php /usr/local >"$rec/shared-descriptors"
  (
    if router /usr/local/bin/php /restarting-observer.php /usr/local >"$rec/shared-observer";then exit 0;fi
    router ps -axo pid,uid,comm,args |awk '/daemon: freesense-lab|fs-observer-[0-9a-f]+\/observer.php/ && /daemon:|php \// {print}' |head -12 >"$rec/observer-processes"
    for sup in "$ra"/tmp/fs-observer-*/supervisor.pid;do
      test -f "$sup" || continue; pid=$(cat "$sup");router procstat -c "$pid" >>"$rec/observer-processes" || :
      router pgrep -aL -F "${sup#"$ra"}" -U root -f '^daemon: ' >>"$rec/observer-processes" || :
    done
    exit 1
  ) && observer_ok=yes || observer_ok=no
  web status >"$rec/initial-status.json"
  web graphite >"$rec/graphite-draft";start_receiver graphite;gr=$receiver
  web apply >"$rec/graphite-applied";cmp "$rec/graphite-draft" "$rec/graphite-applied"
  ctl=$ra/var/run/freesense-telegraf/control
  supervisor=$(cat "$ctl/supervisor.pid");child=$(cat "$ctl/child.pid")
  router procstat -c "$supervisor" >"$rec/supervisor-identity"
  test "$(router ps -o uid= -p "$child" | tr -d ' ')" = 884
  web apply >/dev/null;test "$(cat "$ctl/child.pid")" = "$child";test "$(cat "$ctl/supervisor.pid")" = "$supervisor"
  web status >"$rec/graphite-status.json";grep -q '"running":true' "$rec/graphite-status.json"
  await_metrics graphite 0
  count=$(router /usr/local/bin/php -r 'echo json_decode($argv[1],true)["metrics"];' "$(cat "$rb/tmp/graphite-live")")
  router kill -KILL "$child"
  for n in $(jot 50);do next=$(cat "$ctl/child.pid" 2>/dev/null || :);[ -n "$next" ] && [ "$next" != "$child" ] && break;sleep .1;done
  test -n "$next" && test "$next" != "$child" && test "$(cat "$ctl/supervisor.pid")" = "$supervisor"
  await_metrics graphite "$count"; web status >"$rec/respawn-status.json";grep -q '"running":true' "$rec/respawn-status.json"
  finish_receiver graphite "$gr" graphite
  echo 'Unprivileged ownership, idempotent apply, replacement child, retained supervisor and resumed TCP exports verified.'
  start_receiver plain;original=$receiver;web plain >/dev/null;web apply >/dev/null
  await_metrics plain 0;finish_receiver plain "$original" plain
  router /usr/local/bin/php -r '$r=json_decode($argv[1],true);exit($r["metrics"]>0&&$r["write"]>0&&($r["authorization_headers"]??0)===0?0:1);' "$(cat "$rec/plain.json")"
  start_receiver ok;original=$receiver
  web influx >"$rec/influx-draft";web apply >"$rec/influx-approved"
  await_metrics ok 0
  umask 077
  target_files=$(find "$ra/var/run/freesense-telegraf" -name 'target-*.conf' -type f |wc -l)
  test "$target_files" -eq 1
  stat -f '%u %g %Lp %l' "$ra"/var/run/freesense-telegraf/target-*.conf >"$rec/target-ownership"
  grep -qx '0 884 440 1' "$rec/target-ownership"
  router /usr/local/bin/php -r '$marker=substr(file_get_contents("/tmp/metrics-fixture-secret"),0,32);$files=array_merge(glob("/var/run/freesense-telegraf/agent-*.conf"),glob("/cf/conf/freesense/*.xml"),glob("/cf/conf/freesense/*-approved.json"));foreach($files as $file){if(str_contains(file_get_contents($file),$marker))exit(1);}if(str_contains(shell_exec("/bin/ps -axww -o args="),$marker))exit(1);echo "Secret absent from process arguments, agent configuration, XML and approval record.\n";' >"$rec/credential-boundary"
  web status >"$rec/influx-status.json";grep -q '"hasPassword":true' "$rec/influx-status.json";grep -q '"running":true' "$rec/influx-status.json"
  finish_receiver ok "$original" influx
  router /usr/local/bin/php -r '$r=json_decode($argv[1],true);exit($r["authenticated"]>0&&$r["metrics"]>0&&$r["write"]>0&&$r["database_queries"]===0?0:1);' "$(cat "$rec/influx.json")"
  for response in redirect301 redirect302 redirect303 redirect307 redirect308 redirect-host wrong-cert;do
    start_receiver target;target=$receiver;start_receiver "$response";original=$receiver
    if [ "$response" = wrong-cert ];then sleep 2;else await_metrics "$response" 0;fi
    finish_receiver "$response" "$original" "$response";finish_receiver target "$target" "$response-target"
    router /usr/local/bin/php -r '$r=json_decode($argv[1],true);exit($r["connections"]===0&&$r["authenticated"]===0&&$r["metrics"]===0?0:1);' "$(cat "$rec/$response-target.json")"
  done
  grep -q '"requests":0' "$rec/wrong-cert.json"
  echo 'Authenticated HTTPS line protocol reached the approved collector. Redirects and certificate mismatch reached no second destination.'
  web disable >"$rec/pending-disable";cli stop >/dev/null
  start_receiver slow;slow=$receiver
  router /usr/local/etc/rc.d/freesense_telegraf onestart >"$rec/cold-start.json"
  web status >"$rec/cold-status.json";grep -q '"enabled":false' "$rec/cold-status.json";grep -q '"running":true' "$rec/cold-status.json"
  for n in $(jot 80);do test -f "$rb/tmp/slow-accepted" && break;sleep .05;done;test -f "$rb/tmp/slow-accepted"
  router ps -axo uid,comm |awk '$1==884 && $2=="curl" {n++} END{print n+0;exit(n!=1)}' >"$rec/writers-before-stop"
  client=$(router pgrep -u telegraf -x curl);parent=$(router ps -p "$client" -o ppid= |tr -d ' ')
  router procstat -c "$parent" |grep -q '/usr/local/libexec/freesense-telegraf-write';test "$(router ps -p "$parent" -o uid=|tr -d ' ')" = 884
  router procstat -f "$client" |awk '$3=="3"&&$NF~/\/target-[0-9a-f]+\.conf$/ {n++}END{print "network client pinned targets: " n+0;exit(n!=1)}' >"$rec/generation-lease"
  router kill -KILL "$parent"
  router /usr/local/bin/php -r '$paths=glob("/var/run/freesense-telegraf/target-*.conf");if(count($paths)!==1)exit(1);$f=fopen($paths[0],"rb");if(flock($f,LOCK_EX|LOCK_NB))exit(1);echo "The in-flight child retained its generation after its PHP parent exited.\n";' >>"$rec/generation-lease"
  web apply >"$rec/slow-stop";web status >"$rec/stopped-status.json";grep -q '"state":"disabled"' "$rec/stopped-status.json"
  if router pgrep -u telegraf -x curl >/dev/null;then exit 1;fi
  finish_receiver slow "$slow" slow
  test ! -e "$ctl/child.pid" && test ! -e "$ctl/supervisor.pid" && test ! -e "$ctl/active.json"
  test -z "$(find "$ra/var/run/freesense-telegraf" \( -name 'agent-*.conf' -o -name 'target-*.conf' \))"
  echo 'Confirmed cold replay ignored the saved disable until a new authorized apply. Clean stop verified.'
  test "$observer_ok" = yes
fi
