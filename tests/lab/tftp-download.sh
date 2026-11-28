#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise the admitted provider's actual file permissions with the signed TFTP daemon.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
[ "$#" = 2 ] && [ "$1" = --download-lab ] && [ -x "$2" ] || exit 64
binary=$(realpath "$2")
cd "$(dirname "$0")/../../.."
work=$(mktemp -d /tmp/fs-tftp-proof.XXXXXXXX)
name=fstftp_${work##*.}
owned=''
cleanup() {
	rc=$?
	trap - EXIT
	if [ -n "$owned" ]; then jail -f /dev/null -r "$name" || rc=1; fi
	find "$work" -depth -delete || rc=1
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0755 "$work/tftpboot"
printf 'aP .*\na~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$\n' > "$work/readonly.map"
export TFTP_LAB_ROOT="$work/tftpboot"
# The PHP program must receive its variable names literally.
# shellcheck disable=SC2016
/usr/local/bin/php -r '
require "freesense/src/usr/local/FreeSense/autoload.php";
$pkg = "freesense-packages/ftp/FreeSense-pkg-tftpd/files/usr/local/FreeSense/lib/Packages/Tftp/";
require $pkg . "FileManager.php"; require $pkg . "UploadBatch.php";
$provider = new FreeSense\Packages\Tftp\FileManager(getenv("TFTP_LAB_ROOT"));
$bytes = str_repeat("FreeSense\x00", 180);
$file = new FreeSense\Http\UploadedFile("example.bin", strlen($bytes), static function() use ($bytes) {
    $stream = fopen("php://temp", "w+b"); fwrite($stream, $bytes); rewind($stream); return $stream;
});
$provider->execute("upload", ["revision"=>$provider->values()["revision"], "file"=>[$file]], new DOMDocument);
if (file_get_contents(getenv("TFTP_LAB_ROOT")."/example.bin") !== $bytes) exit(1);'
stat -f '%Su:%Sg %Lp %z bytes' "$work/tftpboot/example.bin"
jail -f /dev/null -c name="$name" host.hostname="$name" path=/ persist vnet
owned=yes
jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
"$binary" -V
jexec "$name" "$binary" -l -4 -s "$work/tftpboot" -p -u nobody -m "$work/readonly.map" -a 127.0.0.1:6969 -P "$work/tftp.pid"
cd "$work"
printf 'binary\nget example.bin %s/retrieved.bin\nquit\n' "$work" | timeout 10 jexec "$name" /usr/bin/tftp 127.0.0.1 6969 > get.log 2>&1
cat get.log
cmp tftpboot/example.bin retrieved.bin
printf 'replacement' > attempted.bin
result=0
printf 'binary\nput %s/attempted.bin example.bin\nquit\n' "$work" | timeout 10 jexec "$name" /usr/bin/tftp 127.0.0.1 6969 > put.log 2>&1 || result=$?
[ "$result" -lt 124 ]
cat put.log
grep -Ei 'access denied|permission denied|access violation|forbidden' put.log
cmp tftpboot/example.bin retrieved.bin
echo 'Retrieved exact multi-block managed upload over UDP. Read-only listener refused overwrite and preserved contents.'
