# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by fleet-monitor.sh after it creates three isolated jail roots.
# The jail names and work directory come from that script; the quoted PHP is literal.
# shellcheck shell=sh disable=SC2154,SC2016
kldstat -m carp >/dev/null 2>&1 || kldload carp
kldstat -m if_bridge >/dev/null 2>&1 || kldload if_bridge
bridge=$(ifconfig bridge create)
ifconfig "$bridge" description "$controller" up
run_member() {
	name=$1
	shift
	jexec "$name" env -u PHPRC -u PHP_INI_SCAN_DIR PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin FREESENSE_CONFIG_DIR=/cfg/system "$@"
}
field() { php -r '$x=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);echo $x[$argv[1]];' "$1"; }
index=0
for member in $members; do
	index=$((index+1))
	hostlink=$(ifconfig epair create)
	links="$hostlink $links"
	device=${hostlink%a}b
	ifconfig "$hostlink" description "$controller" up
	ifconfig "$bridge" addm "$hostlink"
	ifconfig "$device" vnet "$member"
	run_member "$member" ifconfig "$device" inet "192.0.2.$index/24" up
	run_member "$member" php /fixture.php configure "$device" "192.0.2.$index" ha
	if [ "$member" != "$controller" ]; then
		run_member "$member" php /fixture.php configure-carp
		run_member "$member" ifconfig "$device" vhid 7 advskew "$((100*(index-2)))" advbase 1 pass fixture
		run_member "$member" ifconfig "$device" inet 192.0.2.250/24 alias vhid 7
	fi
done
confirm_firewall() {
	target=$1
	digest=$(run_member "$target" freesense-firewall check | field candidate_sha256)
	run_member "$target" freesense-firewall apply "$digest" >/dev/null
}
run_member "$controller" freesense-fleet-controller configure 192.0.2.2,192.0.2.3 8443 51830 >/dev/null
confirm_firewall "$controller"
run_member "$controller" freesense-fleet-controller start >/dev/null
index=1
for member in "$node" "$standby"; do
	index=$((index+1))
	seed=$(run_member "$controller" freesense-fleet-controller factory-for "192.0.2.$index" automatic "member$index" 1 '' fleet-qa | field seed)
	case "$seed" in /cfg/fleet-controller/*) cp "$work/$controller$seed" "$work/$member/cfg/synthetic-seed";; *) exit 1;; esac
	run_member "$member" php /fixture.php stage
	run_member "$member" freesense-fleet automatic
	run_member "$member" freesense-fleet automatic
	test "$(run_member "$member" freesense-fleet status | field state)" = enrolled
	run_member "$member" freesense-fleet prepare
	confirm_firewall "$member"
	run_member "$member" freesense-fleet transport
done
run_member "$controller" freesense-fleet-controller watch >/dev/null
for member in "$node" "$standby"; do run_member "$member" freesense-fleet health; done
run_member "$controller" freesense-fleet-controller poll >/dev/null
run_member "$controller" freesense-fleet-controller poll >/dev/null
run_member "$controller" php /fixture.php verify-pair
