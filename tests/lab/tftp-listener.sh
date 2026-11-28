#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Rehearse the packaged CLI and rc service in an isolated root and VNET.
# shellcheck disable=SC2016
set -eu
[ "$#" = 2 ] && [ "$1" = --vnet-lab ] && [ -x "$2" ] && [ "$(uname -s)" = FreeBSD ] &&
	[ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
binary=$(realpath "$2")
src=$(CDPATH='' cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d /tmp/fs-tftp-listener.XXXXXXXX)
jroot=$work/root
name=fstftpsvc_${work##*.}
owned=''
mounts=''
worker=''
cleanup() {
	result=$?
	trap - EXIT HUP INT TERM
	if [ -n "$owned" ]; then jail -f /dev/null -r "$name" || result=1; fi
	if [ -n "$worker" ]; then wait "$worker" 2>/dev/null || true; fi
	clean=1
	for path in $mounts; do umount "$path" || { clean=0; result=1; }; done
	if [ "$clean" = 1 ]; then
		case "$work" in /tmp/fs-tftp-listener.????????) rm -rf "$work";; *) result=1;; esac
	fi
	exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for dir in etc/defaults var/run var/tmp var/db var/log dev tmp cfg tftpboot upstream prefix; do mkdir -p "$jroot/$dir"; done
chmod 0700 "$jroot/cfg"
for path in bin sbin lib libexec usr opt; do
	mkdir -p "$jroot/$path"
	mount -t nullfs -o ro "/$path" "$jroot/$path"
	mounts="$jroot/$path $mounts"
done
mount -t nullfs -o ro /usr/local "$jroot/upstream"
mounts="$jroot/upstream $mounts"
mount -t devfs devfs "$jroot/dev"
mounts="$jroot/dev $mounts"
devfs -m "$jroot/dev" rule apply hide
for node in null zero random urandom; do devfs -m "$jroot/dev" rule apply path "$node" unhide; done
cp /var/run/ld-elf.so.hints "$jroot/var/run/"
cp "$src/freesense-packages/tests/lab/tftp-negotiation.php" "$jroot/tmp/tftp-negotiation.php"
for file in rc.subr services protocols netconfig; do cp "/etc/$file" "$jroot/etc/"; done
cp /etc/defaults/rc.conf "$jroot/etc/defaults/"
printf 'root:*:0:0::0:0:root:/root:/bin/sh\nnobody:*:65534:65534::0:0:nobody:/nonexistent:/usr/sbin/nologin\n' >"$jroot/etc/master.passwd"
printf 'wheel:*:0:root\nnobody:*:65534:\n' >"$jroot/etc/group"
pwd_mkdb -p -d "$jroot/etc" "$jroot/etc/master.passwd"
cp -R "$src/freesense/src/usr/local/FreeSense" "$jroot/prefix/"
cp -R "$src/freesense-packages/ftp/FreeSense-pkg-tftpd/files/usr/local/." "$jroot/prefix/"
for sub in bin lib; do ln -s "/upstream/$sub" "$jroot/prefix/$sub"; done
mkdir "$jroot/prefix/libexec"
install -m 0555 "$binary" "$jroot/prefix/libexec/in.tftpd"
chmod 0555 "$jroot/prefix/sbin/freesense-tftp" "$jroot/prefix/etc/rc.d/freesense_tftp"
mount -t nullfs -o ro "$jroot/prefix" "$jroot/usr/local"
mounts="$jroot/usr/local $mounts"
jail -f /dev/null -c name="$name" path="$jroot" host.hostname="$name" persist vnet
owned=yes
jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
jexec "$name" ifconfig lo0 inet 127.0.0.2/32 alias
jexec "$name" ifconfig lo0 inet6 ::1/128
jexec "$name" /usr/local/libexec/in.tftpd -V
touch "$jroot/var/log/tftp.log"
printf '*.*\t/var/log/tftp.log\n' >"$jroot/etc/syslog.conf"
jexec "$name" /usr/sbin/syslogd -ss -f /etc/syslog.conf
php() { jexec "$name" env FREESENSE_CONFIG_DIR=/cfg /usr/local/bin/php "$@"; }
service_cmd() { jexec "$name" env FREESENSE_CONFIG_DIR=/cfg /usr/local/etc/rc.d/freesense_tftp "$@"; }
set_policy() {
	php -r 'require "/usr/local/FreeSense/autoload.php";
	$s = new FreeSense\Config\ConfigurationStore("/cfg"); $page = new FreeSense\Packages\Tftp\Settings($s);
	$fields = ["enabled"=>true, "address"=>$argv[1], "blockSize"=>(int)$argv[2], "logging"=>$argv[3]==="yes"] + $page->values();
	$s->editDocument(fn(DOMDocument $d): array => $page->execute("save", $fields, $d));' "$@"
}
get_file() {
	printf 'binary\noptions on\nblocksize %s\ndebug options\nget example.bin /tmp/retrieved\nquit\n' "$2" |
	    timeout 10 jexec "$name" /usr/bin/tftp "$1" 69 >"$work/transfer" 2>&1
	grep -F "option: 'blksize' value: '$2'" "$work/transfer"
	grep -F 'Received 3220 bytes' "$work/transfer"
	cmp "$jroot/tmp/reference" "$jroot/tmp/retrieved"
	rm "$jroot/tmp/retrieved"
}
php -r 'require "/usr/local/FreeSense/autoload.php";
(new FreeSense\Config\ConfigurationStore("/cfg"))->initialize();
$data=str_repeat("TFTP\x00FreeSense", 230);file_put_contents("/tmp/reference",$data);
$file = new FreeSense\Http\UploadedFile("example.bin", strlen($data), static function() use ($data) {
  $s=fopen("php://temp","w+b"); fwrite($s,$data); rewind($s); return $s;
});
$p=new FreeSense\Packages\Tftp\FileManager();$p->execute("upload",["revision"=>$p->values()["revision"],"file"=>[$file]],new DOMDocument);'
service_cmd start
if service_cmd status; then echo 'Fresh TFTP should be stopped.' >&2; exit 1; fi
set_policy 127.0.0.1 1468 yes
service_cmd start
first=$(jexec "$name" pgrep -L -F /var/run/freesense-tftp/child.pid -x in.tftpd)
service_cmd restart
[ "$first" = "$(jexec "$name" pgrep -L -F /var/run/freesense-tftp/child.pid -x in.tftpd)" ]
jexec "$name" sockstat -46lq -P udp -p 69
get_file 127.0.0.1 1468
php /tmp/tftp-negotiation.php 127.0.0.1 1468
for _ in $(jot 20); do grep -Eiq 'RRQ.*example.bin' "$jroot/var/log/tftp.log" && break; sleep 0.1; done
grep -Ei 'RRQ.*example.bin' "$jroot/var/log/tftp.log"
printf 'different' >"$jroot/tmp/replacement"
code=0
printf 'binary\nput /tmp/replacement example.bin\nquit\n' | timeout 10 jexec "$name" /usr/bin/tftp 127.0.0.1 69 >"$work/denial" 2>&1 || code=$?
[ "$code" -lt 124 ]
cat "$work/denial"
grep -Ei 'access denied|permission denied|access violation|forbidden' "$work/denial"
cmp "$jroot/tmp/reference" "$jroot/tftpboot/example.bin"
php -r '$s=stream_socket_server("udp://127.0.0.2:69",$e,$m,STREAM_SERVER_BIND); if(!$s) exit(1);
touch("/tmp/occupied"); for($i=0;$i<100 && !file_exists("/tmp/release");++$i){usleep(300000);}' &
worker=$!
for _ in $(jot 20); do [ -f "$jroot/tmp/occupied" ] && break; sleep 0.25; done
test -f "$jroot/tmp/occupied"
set_policy 127.0.0.2 512 no
saved=$(sha256 -q "$jroot/cfg/config.xml")
if service_cmd restart >"$work/rejected" 2>&1; then echo 'Occupied UDP port accepted.' >&2; exit 1; fi
grep -F 'previous listener was restored' "$work/rejected"
[ "$saved" = "$(sha256 -q "$jroot/cfg/config.xml")" ]
service_cmd status | grep -F '127.0.0.1:69'
get_file 127.0.0.1 1468
touch "$jroot/tmp/release"
wait "$worker"
worker=''
set_policy ::1 512 no
service_cmd restart
service_cmd status | grep -F '[::1]:69'
jexec "$name" sockstat -46lq -P udp -p 69
requests=$(grep -Eic 'RRQ.*example.bin' "$jroot/var/log/tftp.log")
get_file ::1 512
php /tmp/tftp-negotiation.php ::1 512
sleep 0.3
[ "$requests" = "$(grep -Eic 'RRQ.*example.bin' "$jroot/var/log/tftp.log")" ]
printf '<broken' >"$jroot/cfg/config.xml"
service_cmd stop
if service_cmd status; then echo 'Owned listener survived stop.' >&2; exit 1; fi
[ -z "$(jexec "$name" sockstat -46lq -P udp -p 69)" ]
cmp "$jroot/tmp/reference" "$jroot/tftpboot/example.bin"
echo 'PASS real IPv4 and IPv6 downloads, denied network writes, idempotent rc restart, collision rollback and owned stop.'
