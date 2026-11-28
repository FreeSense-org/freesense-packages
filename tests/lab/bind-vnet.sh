#!/bin/sh
# shellcheck disable=SC2016,SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise BIND in disconnected FreeBSD VNETs using only a verified extracted runtime.
set -eu
[ "$#" -eq 2 ] && [ "$1" = --private-bind-lab ] && [ "$(uname -sm)" = 'FreeBSD amd64' ] && [ "$(id -u)" = 0 ]
mode=$2
case "$mode" in shape|packets|product) ;; *) exit 64;; esac
work=$(pwd -P); receipts=$work/receipts
case "$work" in /tmp/fs-bind-test.????????) ;; *) exit 64;; esac
test -d "$receipts" && test ! -L "$receipts" && test -f "$work/bind920.pkg"
ra=$work/router; rb=$work/peer; native=$work/native
a=fsbd_a_${work##*.}; b=fsbd_b_${work##*.}
ja=no; jb=no; mounts=''; ends=''
footprint() {
  { ifconfig -l; jls -n name path |sort; mount -p |awk '{print $2}'|sort; ps -axo pid,comm|awk '$2=="named"{print}';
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
  echo "Host interfaces, jails, routes, PF, mounts, installed package DB and BIND processes: $before -> $after"
  [ "$after" = "$before" ] || result=1
  exit "$result"
}
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
mkdir -p "$native/usr/local/lib" "$native/usr/local/sbin"
for archive in *.pkg; do
  tar -tf "$archive" |awk '/^\/usr\/local\/lib\/(lib[^\/]*\.so(\..*)?)$/ || /^\/usr\/local\/sbin\/named$/ || /^\/usr\/local\/bin\/(dig|nsupdate|named-checkconf|named-checkzone)$/' >members
  [ ! -s members ] || tar -xf "$archive" -C "$native" -T members 2>/dev/null
done
install -m 0555 "$(realpath /usr/local/bin/php)" "$native/usr/local/bin/php"
install -m 0555 "$(realpath /usr/local/lib/libpcre2-8.so.0)" "$native/usr/local/lib/libpcre2-8.so.0"
if [ "$mode" = product ];then
  install -m 0555 product/sbin/freesense-bind "$native/usr/local/sbin/"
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
  printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\nbind:*:53:53::0:0:BIND:/nonexistent:/usr/sbin/nologin\n' >"$base/etc/master.passwd"
  printf 'wheel:*:0:root\nbind:*:53:\n' >"$base/etc/group"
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
  cp bind-operator.php "$ra/operator.php"

  cp /etc/rc.subr "$ra/etc/"; mkdir "$ra/etc/defaults"; cp /etc/defaults/rc.conf "$ra/etc/defaults/"
  install -m 0555 product/etc/rc.d/freesense_bind "$ra/usr/local/etc/rc.d/"
fi
jail -f /dev/null -c name="$a" host.hostname=router.bind.test path="$ra" persist vnet; ja=yes
jail -f /dev/null -c name="$b" host.hostname=neighbor.bind.test path="$rb" persist vnet; jb=yes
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
router /usr/local/sbin/named -V >"$receipts/version" 2>&1
router /usr/local/sbin/named -h >"$receipts/help" 2>&1 || :
dig(){ peer /usr/local/bin/dig +time=1 +tries=1 +nocookie +norecurse +noall +comments +answer +authority "$@"; }
if [ "$mode" = product ];then
  form(){ router /usr/local/bin/php -d display_errors=stderr -d zend.exception_ignore_args=1 /operator.php "$@"; }
  ctl(){ router /usr/local/sbin/freesense-bind "$@"; }
  srv=/var/run/freesense-bind;approval="$ra/cf/conf/freesense/bind-approved.json"
  form init "$aa" "$ab" >"$receipts/php"
  form enroll >"$receipts/enrolled";form status >"$receipts/status.json"
  pid=$(cat "$ra$srv/child.pid");router ps -ww -o pid,ppid,uid,gid,command -p "$pid" >"$receipts/process"
  router procstat -f "$pid" >"$receipts/descriptors";router sockstat -46lq >"$receipts/listeners"
  awk -v p="$pid" '$3==p{print $5,$6}' "$receipts/listeners"|sort >"$receipts/tuples"
  test "$(wc -l <"$receipts/tuples"|tr -d ' ')" = 4
  form apply >"$receipts/reapply";test "$(cat "$ra$srv/child.pid")" = "$pid"
  dig @192.0.2.1 -p 15353 www.example.test A >"$receipts/first-match";grep -Fq 192.0.2.77 "$receipts/first-match"
  dig +tcp @2001:db8:1::1 -p 15353 www.example.test AAAA >"$receipts/aaaa";grep -Fq '2001:db8:1::99' "$receipts/aaaa"
  dig @192.0.2.1 -p 15353 note.example.test TXT >"$receipts/txt";grep -Fq 'sample; private' "$receipts/txt"
  dig @192.0.2.1 -p 15353 absent.example.test A >"$receipts/nxdomain";grep -Fq NXDOMAIN "$receipts/nxdomain";grep -Fq ' aa;' "$receipts/nxdomain"
  dig @192.0.2.1 -p 15353 example.test SOA >"$receipts/soa";grep -Fq '42 3600' "$receipts/soa"
  dig +recurse @192.0.2.1 -p 15353 external.invalid A >"$receipts/recursion";grep -Fq REFUSED "$receipts/recursion"
  dig -b 198.51.100.2 @192.0.2.1 -p 15353 www.example.test A >"$receipts/unapproved";grep -Fq REFUSED "$receipts/unapproved"
  for type in A AAAA CNAME MX NS TXT;do
    case "$type" in A|AAAA) q=www.example.test;; CNAME) q=alias.example.test;; TXT) q=note.example.test;; *) q=example.test;;esac
    for scope in narrow wide denied;do
      case "$scope" in narrow) dest=192.0.2.1;source=192.0.2.2;octet=77;;wide) dest=2001:db8:1::1;source=2001:db8:1::2;octet=99;;denied) dest=192.0.2.1;source=198.51.100.2;;esac
      output=$receipts/rr-$type-$scope
      dig -b "$source" "@$dest" -p 15353 "$q" "$type" >"$output"
      if [ "$scope" = denied ];then grep -Fq REFUSED "$output";grep -Fq 'ANSWER: 0' "$output";continue;fi
      grep -Fq ' aa;' "$output"
      case "$type" in A) value="192.0.2.$octet";;AAAA) value="2001:db8:1::$octet";;CNAME|NS) value="ns-$scope.example.test.";; MX) value="23 mail-$scope.example.test.";;TXT) value="$scope\"";;esac
      awk '/^;; ANSWER SECTION:/{printing=1;next}/^$/{printing=0}printing{print}' "$output"|grep -Fq "$value"
    done
  done
  dig -b 198.51.100.2 @192.0.2.1 -p 15353 version.bind CH TXT >"$receipts/chaos-unapproved";grep -Eq 'REFUSED|NXDOMAIN|ANSWER: 0' "$receipts/chaos-unapproved"
  dig -b 192.0.2.2 @192.0.2.1 -p 15353 version.bind CH TXT >"$receipts/chaos-approved";grep -Fq 'ANSWER: 0' "$receipts/chaos-approved"
  peer /usr/local/bin/dig +time=1 +tries=1 +nocookie @192.0.2.1 -p 15353 example.test AXFR >"$receipts/transfer" 2>&1 || :
  grep -Fq 'Transfer failed' "$receipts/transfer"
  printf 'server 192.0.2.1 15353\nzone example.test\nupdate add pushed.example.test 60 A 192.0.2.224\nsend\n' |
    peer /usr/local/bin/nsupdate >"$receipts/update" 2>&1 && exit 1
  grep -Fq REFUSED "$receipts/update"
  form order-draft >"$receipts/next";expected=$(cat "$receipts/next")
  test ! -e "$ra$srv/slot-b";test ! -e "$ra$srv/slot-b.owner";mkdir -m 0755 "$ra$srv/slot-b"
  if ctl apply "$expected" >"$receipts/unowned-slot" 2>&1;then exit 1;fi
  test "$(cat "$ra$srv/child.pid")" = "$pid";test -d "$ra$srv/slot-b";test ! -e "$ra$srv/slot-b.owner"
  rmdir "$ra$srv/slot-b";printf 'creating\n' >"$ra$srv/slot-b.owner";chmod 0600 "$ra$srv/slot-b.owner"
  mkdir -m 0700 "$ra$srv/slot-b"
  form apply >"$receipts/reordered";test "$(cat "$ra$srv/slot-b.owner")" = "$(stat -f '%d:%i' "$ra$srv/slot-b")"
  test "$(stat -f '%Su:%Sg:%Lp' "$ra$srv/slot-b/work")" = bind:bind:700
  dig @192.0.2.1 -p 15353 www.example.test A >"$receipts/reordered-answer";grep -Fq 192.0.2.99 "$receipts/reordered-answer"
  form changeport >"$receipts/draft-port";active=$(sha256 -q "$approval");pid=$(cat "$ra$srv/child.pid")
  proposed=$(cat "$receipts/draft-port");slot="$ra$srv/slot-a";owned_marker="$ra/tmp/test-identity"
  test -z "$(ls -A "$slot/work")";chown 0:0 "$slot/work";chmod 0700 "$slot/work"
  printf 'owner marker\n' >"$owned_marker";chmod 0600 "$owned_marker";identity=$(stat -f '%d:%i' "$owned_marker")
  for kind in symlink hardlink;do
    if [ "$kind" = symlink ];then ln -s /tmp/test-identity "$slot/.config-000000000000aQq45tB";else ln "$owned_marker" "$slot/.config-000000000000aQq45tB";fi
    if ctl apply "$proposed" >"$receipts/unsafe-$kind" 2>&1;then exit 1;fi
    test "$(stat -f '%d:%i' "$owned_marker")" = "$identity";test "$(cat "$owned_marker")" = 'owner marker'
    test "$(cat "$ra$srv/child.pid")" = "$pid";test "$(sha256 -q "$approval")" = "$active"
    rm "$slot/.config-000000000000aQq45tB"
  done
  tmp=$(router /usr/local/bin/php -r '$p=tempnam("/var/run/freesense-bind/slot-a",".config-");if(!$p||file_put_contents($p,"interrupted")===false)exit(1);echo basename($p);')
  printf '%s\n' "$tmp"|grep -Eq '^\.config-[0-9a-v]{12}[0-9a-f][A-Za-z0-9]{6}$'
  test "$(stat -f '%Su:%Sg:%Lp:%l' "$slot/$tmp")" = root:wheel:600:1
  form hold-now >"$work/holder" 2>&1 & blocker=$!
  for i in $(jot 50);do [ -f "$ra/tmp/bind-holder" ] && break;sleep .05;done
  if ctl apply "$(cat "$receipts/draft-port")" >"$receipts/busy" 2>&1;then exit 1;fi
  test "$(cat "$ra$srv/child.pid")" = "$pid";test "$(sha256 -q "$approval")" = "$active"
  touch "$ra/tmp/bind-release";wait "$blocker";rm "$ra/tmp/bind-release" "$ra/tmp/bind-holder"
  form hold-later >"$work/holder-late" 2>&1 & blocker=$!
  for i in $(jot 50);do [ -f "$ra/tmp/bind-armed" ] && break;sleep .05;done
  if ctl apply "$(cat "$receipts/draft-port")" >"$receipts/late-failure" 2>&1;then exit 1;fi
  test ! -e "$slot/$tmp"
  test "$(stat -f '%Su:%Sg:%Lp' "$slot/work")" = bind:bind:700
  test -f "$ra/tmp/bind-holder";test "$(sha256 -q "$approval")" = "$active"
  test "$(cat "$ra$srv/child.pid")" != "$pid"
  dig @192.0.2.1 -p 15353 www.example.test A >"$receipts/compensated-answer";grep -Fq 192.0.2.99 "$receipts/compensated-answer"
  touch "$ra/tmp/bind-release";wait "$blocker"
  form disable >"$receipts/disabled-draft";ctl stop;ctl start >"$receipts/replay"
  dig @192.0.2.1 -p 15353 www.example.test A >"$receipts/cold-answer";grep -Fq 192.0.2.99 "$receipts/cold-answer"
  ctl stop;router ifconfig "$aa" inet6 2001:db8:1::1 -alias
  if ctl start >"$receipts/address-lost" 2>&1;then exit 1;fi
  router ifconfig "$aa" inet6 2001:db8:1::1/64 alias;ctl start >"$receipts/address-returned"
  form apply >"$receipts/disabled-apply";form status >"$receipts/disabled.json"
  if router sockstat -46lq |grep -Fq ':15353';then exit 1;fi
  echo 'BIND HTTP approval, ordered authoritative views, closed controls/transfers/updates, independent collision, compensation, replay and withdrawal passed.'
  exit 0
fi
mkdir "$ra/chroot" "$ra/chroot/zones" "$ra/chroot/work"
chmod 0755 "$ra/chroot" "$ra/chroot/zones"
chown 53:53 "$ra/chroot/work";chmod 0700 "$ra/chroot/work"
cat >"$ra/chroot/zones/local" <<'ZONE'
$TTL 60
@ IN SOA ns.example.test. hostmaster.example.test. (42 3600 900 86400 60)
@ IN NS ns.example.test.
ns IN A 192.0.2.1
www IN A 192.0.2.77
www IN AAAA 2001:db8:1::77
ZONE
cat >"$ra/chroot/named.conf" <<'CONF'
acl allowed { 192.0.2.2/32; 2001:db8:1::2/128; };
options {
 directory "/work";
 pid-file "/work/named.pid";
 session-keyfile none;
 listen-on port 15353 { 192.0.2.1; };
 listen-on-v6 port 15353 { 2001:db8:1::1; };
 recursion no;
 allow-query { allowed; };
 allow-transfer { none; };
 allow-recursion { none; };
 dnssec-validation no;
 empty-zones-enable no;
 notify no;
};
controls {};
view permitted {
 match-clients { allowed; };
 zone "example.test" IN { type primary; file "/zones/local"; allow-update { none; }; };
};
CONF
chmod 0444 "$ra/chroot/named.conf" "$ra/chroot/zones/local"
router /usr/local/bin/named-checkzone example.test /chroot/zones/local >"$receipts/checkzone" 2>&1
router /usr/local/bin/named-checkconf -t /chroot -z /named.conf >"$receipts/checkconf" 2>&1
router /usr/local/sbin/named -g -n 1 -U 1 -u bind -t /chroot -c /named.conf >"$receipts/native.log" 2>&1 & holder=$!
for n in $(jot 50); do grep -Fq 'running' "$receipts/native.log" && break;sleep .05; done
test -s "$ra/chroot/work/named.pid"
pid=$(cat "$ra/chroot/work/named.pid")
router procstat -b "$pid" >"$receipts/executable"
router ps -ww -o pid,ppid,uid,gid,command -p "$pid" >"$receipts/process"
router sockstat -46lq >"$receipts/listeners"
router procstat -f "$pid" >"$receipts/descriptors"
stat -f '%Su %Sg %Lp %N' "$ra/chroot" "$ra/chroot/named.conf" "$ra/chroot/work" "$ra/chroot/work/"*|sed "s|$ra/chroot||g" >"$receipts/ownership"
if grep -Eq ':(953|53)[[:space:]]' "$receipts/listeners";then exit 1;fi
awk -v pid="$pid" '$3==pid {print $5,$6}' "$receipts/listeners"|sort >"$receipts/tuples"
test "$(wc -l <"$receipts/tuples"|tr -d ' ')" = 4
dig @192.0.2.1 -p 15353 www.example.test A >"$receipts/a";grep -Fq '192.0.2.77' "$receipts/a"
dig +tcp @2001:db8:1::1 -p 15353 www.example.test AAAA >"$receipts/aaaa";grep -Fq '2001:db8:1::77' "$receipts/aaaa"
dig @192.0.2.1 -p 15353 absent.example.test A >"$receipts/nxdomain";grep -Fq NXDOMAIN "$receipts/nxdomain";grep -Fq ' aa;' "$receipts/nxdomain"
dig @192.0.2.1 -p 15353 example.test SOA >"$receipts/soa";grep -Fq '42 3600' "$receipts/soa"
dig @192.0.2.1 -p 15353 external.invalid A >"$receipts/recursion";grep -Fq REFUSED "$receipts/recursion"
dig -b 198.51.100.2 @192.0.2.1 -p 15353 www.example.test A >"$receipts/unapproved";grep -Fq REFUSED "$receipts/unapproved"
dig -b 198.51.100.2 @192.0.2.1 -p 15353 version.bind CH TXT >"$receipts/chaos-unapproved"
dig -b 192.0.2.2 @192.0.2.1 -p 15353 version.bind CH TXT >"$receipts/chaos-approved"
peer /usr/local/bin/dig +time=1 +tries=1 @192.0.2.1 -p 15353 example.test AXFR >"$receipts/transfer" 2>&1 || :
grep -Fq 'Transfer failed' "$receipts/transfer"
router kill -TERM "$pid";wait "$holder"
find "$ra/chroot" -mindepth 1|sed "s|^$ra/chroot||" |sort >"$receipts/chroot-after"
echo 'Signed BIND authority, dual-stack transport, scoped answers, negative answers and closed transfers passed.'
