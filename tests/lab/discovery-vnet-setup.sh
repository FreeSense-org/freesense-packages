# shellcheck disable=SC2034,SC2154
# Shared isolated VNET topology for discovery daemon acceptance. Source from its package fixture.
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
work=$(mktemp -d /tmp/fs-discovery.XXXXXXXX)
jroot=$work/root
router=fsdiscr_${work##*.}; lan=fsdiscl_${work##*.}; opt=fsdisco_${work##*.}; other=fsdiscx_${work##*.}
jails='' pairs='' mounts='' captures=''
stop_captures() {
	for pid in $captures; do kill -INT "$pid" 2>/dev/null || true; done
	for pid in $captures; do wait "$pid" || true; done
	captures=''
}
cleanup() {
	result=$?
	trap - EXIT HUP INT TERM
	stop_captures
	for jailname in $jails; do jail -f /dev/null -r "$jailname" || result=1; done
	for link in $pairs; do
		if ifconfig "$link" >"$work/returned" 2>/dev/null; then
			if grep -Fq "description: $router" "$work/returned"; then ifconfig "$link" destroy || result=1
			else echo "Unowned returned link $link" >&2; result=1; fi
		fi
	done
	clean=1
	for path in $mounts; do umount "$path" || { clean=0; result=1; }; done
	if [ -n "${evidence_dir:-}" ]; then
		for file in "$work"/*.pcap "$work"/*.capture "$work"/*.txt "$work"/*.conf; do
			[ ! -f "$file" ] || cp "$file" "$evidence_dir/" || result=1
		done
	fi
	if [ "$clean" = 1 ]; then case "$work" in /tmp/fs-discovery.????????) rm -rf "$work";; *) result=1;; esac; fi
	exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
umask 077
for path in etc/defaults var/run var/tmp var/db var/log dev tmp cf/conf/freesense upstream prefix; do
	mkdir -p "$jroot/$path"
done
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
if [ "$lab_mode" = --scoped-pf-lab ]; then
	[ -c /dev/pf ] && kldstat -q -m pf || exit 1
	devfs -m "$jroot/dev" rule apply path pf unhide
	cp /etc/pf.os "$jroot/etc/"
fi
if [ "$daemon_name" = mcast-bridge ]; then
	devfs -m "$jroot/dev" rule apply path 'bpf*' unhide
fi
cp /var/run/ld-elf.so.hints "$jroot/var/run/"
for file in rc.subr services protocols netconfig; do cp "/etc/$file" "$jroot/etc/"; done
cp /etc/defaults/rc.conf "$jroot/etc/defaults/"
printf 'root:*:0:0::0:0:root:/root:/bin/sh\n' > "$jroot/etc/master.passwd"
printf 'wheel:*:0:root\n' > "$jroot/etc/group"
if [ "$daemon_name" = avahi-daemon ]; then
	printf 'avahi:*:558:558::0:0:Avahi:/nonexistent:/usr/sbin/nologin\n' >> "$jroot/etc/master.passwd"
	printf 'avahi:*:558:\n' >> "$jroot/etc/group"
fi
if command -v package_accounts >/dev/null 2>&1; then package_accounts; fi
pwd_mkdb -p -d "$jroot/etc" "$jroot/etc/master.passwd"
cp "$fixtures/$policy_fixture" "$jroot/tmp/"
cp -R "$src/freesense/src/usr/local/FreeSense" "$jroot/prefix/"
cp -R "$src/freesense-packages/net/$wrapper/files/usr/local/." "$jroot/prefix/"
if [ "$lab_mode" = --scoped-pf-lab ]; then
	install -m 0555 "$src/freesense/src/usr/local/sbin/freesense-firewall" "$jroot/prefix/sbin/"
fi
mkdir -p "$jroot/prefix/bin"
ln -s /upstream/bin/php "$jroot/prefix/bin/php"
if command -v package_libraries >/dev/null 2>&1; then
	package_libraries
elif [ "$daemon_name" = avahi-daemon ]; then
	install -d -m 0755 "$jroot/prefix/lib" "$jroot/prefix/etc/avahi/services"
	for family in libavahi-common libavahi-core libdbus-1 libdaemon libintl libexpat; do
		cp -P "$avahi_prefix/lib/$family".so.* "$jroot/prefix/lib/"
	done
	for original in /usr/local/lib/*; do
		target="$jroot/prefix/lib/${original##*/}"
		[ -e "$target" ] || [ -L "$target" ] || ln -s "/upstream/lib/${original##*/}" "$target"
	done
	for sample in "$avahi_prefix"/etc/avahi/services/*.service*; do
		[ -f "$sample" ] || continue
		leaf=${sample##*/}; install -m 0444 "$sample" "$jroot/prefix/etc/avahi/services/${leaf%.sample}"
	done
	cp -R "$src/freesense-packages/net/FreeSense-pkg-mDNS-Bridge/files/usr/local/." "$jroot/prefix/"
	install -m 0555 "$mdns_binary" "$jroot/prefix/bin/mdns-bridge"
	chmod 0555 "$jroot/prefix/sbin/freesense-mdns-bridge"
	# The stock daemon drops to the signed port's account before it reads service definitions.
	chmod 0755 "$jroot" "$jroot/etc" "$jroot/var" "$jroot/var/run" "$jroot/prefix" "$jroot/prefix/etc" "$jroot/prefix/etc/avahi" "$jroot/prefix/etc/avahi/services" "$jroot/prefix/sbin" "$jroot/dev"
else
	ln -s /upstream/lib "$jroot/prefix/lib"
fi
chmod 0555 "$jroot/prefix/sbin/$cli_name" "$jroot/prefix/etc/rc.d/$rc_name"
if [ "$daemon_name" = mcast-bridge ]; then
	install -d -m 0755 "$jroot/prefix/libexec/freesense"
	install -m 0555 "$binary" "$jroot/prefix/libexec/freesense/mcast-bridge"
elif [ "$daemon_name" = avahi-daemon ]; then
	install -m 0555 "$binary" "$jroot/prefix/sbin/avahi-daemon"
else
	install -m 0555 "$binary" "$jroot/prefix/${native_binary_path:-bin/$daemon_name}"
fi
mount -t nullfs -o ro "$jroot/prefix" "$jroot/usr/local"
mounts="$jroot/usr/local $mounts"
for name in "$router" "$lan" "$opt" "$other"; do
	path=/
	if [ "$name" = "$router" ]; then path=$jroot; fi
	jail -f /dev/null -c name="$name" path="$path" host.hostname="$name" persist vnet allow.raw_sockets
	jails="$name $jails"
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
done
pair() {
	a=$(ifconfig epair create)
	if ! ifconfig "$a" description "$router"; then ifconfig "$a" destroy; exit 1; fi
	pairs="$a $pairs"
	b=${a%a}b
	ifconfig "$a" vnet "$router"
	ifconfig "$b" vnet "$1"
	jexec "$router" ifconfig "$a" inet "$2.1/24" up
	jexec "$1" ifconfig "$b" inet "$2.2/24" up
	jexec "$1" route -n add -net 224.0.0.0/4 -iface "$b" >/dev/null
	jexec "$router" ifconfig "$a" inet6 -ifdisabled auto_linklocal
	jexec "$1" ifconfig "$b" inet6 -ifdisabled auto_linklocal
	jexec "$router" ifconfig "$a" inet6 "2001:db8:$3::1" prefixlen 64 alias
	jexec "$1" ifconfig "$b" inet6 "2001:db8:$3::2" prefixlen 64 alias
}
pair "$lan" 192.0.2 1; la=$a; lp=$b
pair "$opt" 198.51.100 2; oa=$a; op=$b
pair "$other" 203.0.113 3; xa=$a; xp=$b
for name in "$router" "$lan" "$opt" "$other"; do
	i=0
	while jexec "$name" ifconfig -a inet6 | grep -Eq 'tentative|duplicated'; do
		i=$((i+1)); [ "$i" -le 60 ] || { echo "IPv6 test addresses unavailable on $name" >&2; exit 1; }; sleep .1
	done
done
echo "Selected LAN=$la OPT=$oa, unselected link=$xa"
