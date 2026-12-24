<?php
/*
 * fleet.inc
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2026 The FreeSense Project
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * FreeSense Fleet controller: package hooks and the system side.
 *
 * Settings (config.xml installedpackages/fleet, kept small): enable, the
 * connection points (points: JSON list of interface, enrollment port (TCP)
 * and the address firewalls use there, empty: the interface's own) and
 * wg_port (UDP, default 51830, one for all points: WireGuard listens on one
 * port). Everything else is in the data directory (fleet/fleet_store.inc).
 *
 * The controller runs
 *   - the WireGuard interface wgfctl0 at host 1 of the overlay, one peer per box,
 *   - its own nginx for the enrollment endpoint, serving only /fleet/join/,
 *     with a pid file outside the nginx*.pid pattern that rc.restart_webgui kills,
 *   - pass rules for those two ports, and
 *   - a status poll every minute (freesense-fleet-poll): each box's
 *     /api/v1/management/status through the tunnel, its certificate pinned.
 */

require_once('fleet/fleet_store.inc');
require_once('fleet/fleet_enroll.inc');
require_once('fleet/fleet_backup.inc');
require_once('fleet/fleet_groups.inc');
require_once('fleet/fleet_manage.inc');
require_once('fleet/fleet_ops.inc');
require_once('fleet/fleet_list.inc');
require_once('fleet/fleet_updates.inc');
require_once('fleet/fleet_rollouts.inc');
require_once('fleet/fleet_schedules.inc');
require_once('fleet/fleet_backup_sets.inc');
require_once('fleet/fleet_replicas.inc');
require_once('fleet/fleet_policy.inc');
require_once('fleet/fleet_templates.inc');
require_once('fleet/fleet_users.inc');
require_once('fleet/fleet_naming.inc');
require_once('fleet/fleet_factory.inc');
require_once('fleet/fleet_alerts.inc');
require_once('fleet/fleet_kiosk.inc');
require_once('fleet/fleet_template_settings.inc');
require_once('fleet/fleet_template_rules.inc');
require_once('fleet/fleet_conn.inc');
require_once('fleet/fleet_tailscale.inc');
require_once('fleet/fleet_ha.inc');
require_once('fleet/fleet_ha_setup.inc');
require_once('fleet/fleet_standby.inc');
require_once('fleet/fleet_access.inc');
require_once('fleet/fleet_widget.inc');
require_once('fleet/fleet_samples.inc');
require_once('fleet/fleet_inet.inc');
require_once('fleet/fleet_trends.inc');
require_once('fleet/fleet_stats.inc');

define('FLEET_CTL_IF', 'wgfctl0');
define('FLEET_ENROLL_CONF', '/var/etc/fleet-enroll.conf');
define('FLEET_ENROLL_PID', '/var/run/fleet-enroll.pid');
define('FLEET_ENROLL_DOCROOT', '/usr/local/pkg/fleet/enroll');
define('FLEET_NODE_API_PORT_DEFAULT', 8444);
define('FLEET_MISSES_DEGRADED', 3);
define('FLEET_MISSES_OFFLINE', 10);
define('FLEET_POLL_INTERVALS', array(10, 15, 30, 60));
/* When no poll ran for this long (seconds), the controller was away: a firewall's silence counts from its return. */
define('FLEET_POLL_GAP', 180);
/* A check cut off after this many seconds counts as "no answer"; one that had less time says nothing. */
define('FLEET_POLL_CUT', 10);

/*
 * Every tunable value of Fleet, shown on Fleet > Settings in its section:
 * key => array(section, unit, default, min, max, label, help). Units:
 * 'min', 's', 'h', 'd', 'ms', 'pct', a counted noun ('count', 'checks',
 * 'backups', 'firewalls', 'tries', 'weeks', 'months', 'perhour'), 'bool'
 * (min/max unused), 'choice' (min is the
 * list). Code reads them with fleet_setting(); nothing here is hard-coded
 * elsewhere. New features add their values here.
 */
define('FLEET_SETTINGS_SECTIONS', array('controller' => 'Controller', 'monitoring' => 'Monitoring', 'actions' => 'Actions and notices',
    'backups' => 'Backups', 'updates' => 'Updates', 'schedules' => 'Schedules', 'access' => 'Access', 'standby' => 'Standby server', 'selfcheck' => 'Self-check', 'advanced' => 'Advanced'));
/* Settings that only matter while a switch is on: shown as one sub-section under that switch. */
define('FLEET_TUNABLE_GROUPS', array(
	'inet' => array('master' => 'inet_enable', 'label' => 'Internet connection', 'keys' => array('inet_interval', 'inet_grace',
	    'inet_loss_warn', 'inet_loss_bad', 'inet_latency_warn', 'inet_jitter_warn', 'inet_flaps_warn', 'inet_wide_pct', 'inet_all')),
));
define('FLEET_TUNABLES', array(
	'poll_interval' => array('monitoring', 'choice', 15, array(10, 15, 30, 60), null, 'Check each firewall every',
	    'How quickly the dashboard sees a change. Shorter intervals cost a little more traffic over each tunnel.'),
	'silent_degraded' => array('monitoring', 'min', 1, 1, 10, 'Degraded after',
	    'A firewall that does not answer for this long is marked degraded (at least three checks).'),
	'silent_offline' => array('monitoring', 'min', 5, 2, 60, 'Offline after',
	    'A firewall that does not answer for this long is marked offline (at least ten checks).'),
	'inet_enable' => array('monitoring', 'bool', false, null, null, 'Watch the internet connection of each firewall',
	    'Reads the gateway quality every firewall measures (latency, jitter, loss), keeps its history, and tells you when a firewall loses its internet, has a poor connection, or moves to another WAN. It shows on the dashboard, the firewall pages, Firewalls > Internet and the NOC live view.'),
	'inet_interval' => array('monitoring', 'min', 5, 1, 15, 'Check the internet every',
	    'How often the gateways are read. Each firewall still measures its gateways all the time; this is how often the controller keeps a value.'),
	'inet_grace' => array('monitoring', 'checks', 2, 1, 10, 'Alert after bad checks in a row',
	    'A short spike does not raise an alert.'),
	'inet_loss_warn' => array('monitoring', 'pct', 5, 1, 50, 'Poor connection at packet loss of',
	    'Packet loss to the monitor address of the gateway.'),
	'inet_loss_bad' => array('monitoring', 'pct', 20, 2, 100, 'No internet at packet loss of',
	    'Also when the firewall itself marks the gateway down.'),
	'inet_latency_warn' => array('monitoring', 'ms', 150, 10, 5000, 'Poor connection at latency of',
	    'Round-trip time to the monitor address of the gateway.'),
	'inet_jitter_warn' => array('monitoring', 'ms', 30, 1, 2000, 'Poor connection at jitter of',
	    'How much the round-trip time varies.'),
	'inet_flaps_warn' => array('monitoring', 'perhour', 4, 0, 60, 'Unstable connection above',
	    'Changes of the default gateway between up, poor and down per hour before Fleet tells you. 0: never.'),
	'inet_wide_pct' => array('monitoring', 'pct', 30, 5, 100, 'Upstream outage at',
	    'Share of the fleet that loses its internet at the same time (at least three firewalls): one alert instead of one per firewall.'),
	'ts_expiry_auto' => array('access', 'bool', true, null, null, 'Turn Tailscale key expiry off for firewalls on a Tailscale path',
	    'With a Tailscale API token, Fleet turns key expiry off when it sets up the Tailscale path of a firewall, so the path does not drop months later (FLEET-E136). Off: you do it in the Tailscale admin console.'),
	'poll_parallel' => array('monitoring', 'firewalls', 10, 1, 50, 'Check at once at most',
	    'Firewalls that do not answer wait for their time-out side by side. More is faster for big fleets and puts more load on the controller; 1 checks one by one.'),
	'inet_all' => array('monitoring', 'bool', false, null, null, 'Keep the history of every gateway, not only the default one',
	    'For firewalls with several WANs. More rows in the database.'),
	'toast_done' => array('actions', 'bool', true, null, null, 'Tell me when an action is done',
	    'A short notice on any WebUI page when a reboot, backup or restore finishes.'),
	'toast_failed' => array('actions', 'bool', true, null, null, 'Tell me when an action fails',
	    'A notice that stays until it is closed.'),
	'nav_failed' => array('actions', 'min', 10, 1, 60, 'Failed action in the top bar for',
	    'The Fleet item in the top bar shows a red count this long after an action failed.'),
	'show_done' => array('actions', 's', 90, 30, 600, 'Result on the tile for',
	    'How long a firewall\'s tile keeps "Back online" or "Backed up" after an action.'),
	'reboot_timeout' => array('actions', 'min', 10, 5, 30, 'A reboot fails after',
	    'When the firewall is not back in this time. A group reboot stops there.'),
	'backup_quiet' => array('backups', 'min', 5, 1, 60, 'Back up a change after',
	    'The configuration must be unchanged this long. Several saves in a row give one backup.'),
	'backup_keep_last' => array('backups', 'backups', 10, 1, 500, 'Keep the newest',
	    'For firewalls in no backup set. Backup sets (Backups > Sets) can keep more or less.'),
	'backup_keep_daily' => array('backups', 'd', 14, 0, 366, 'Daily backups for', 'The newest backup of each day; 0 keeps none by the day.'),
	'backup_keep_weekly' => array('backups', 'weeks', 8, 0, 260, 'Weekly backups for', 'The newest backup of each week; 0 keeps none by the week.'),
	'backup_keep_monthly' => array('backups', 'months', 12, 0, 120, 'Monthly backups for', 'The newest backup of each month; 0 keeps none by the month.'),
	'backup_safety_days' => array('backups', 'd', 30, 7, 365, 'Keep safety backups for',
	    'Backups taken before a restore. Pinned backups and each firewall\'s newest backup are never removed.'),
	'keep_removed' => array('backups', 'd', 180, 14, 3650, 'Keep backups of removed firewalls for',
	    'A firewall that left the fleet has no keep rule; its backups (pinned ones stay) are removed this long after they were taken.'),
	'backup_parallel' => array('backups', 'firewalls', 10, 1, 50, 'Back up at once at most',
	    'More is faster for big fleets and puts more load on the controller.'),
	'restore_confirm' => array('backups', 'min', 5, 2, 15, 'Undo a restore after',
	    'A restored firewall that does not answer over its tunnel in this time goes back by itself.'),
	'update_check_hours' => array('updates', 'h', 6, 1, 24, 'Check for updates every',
	    'Each firewall checks its own update channel; the dashboard shows the result.'),
	'update_healthy' => array('updates', 'min', 6, 2, 30, 'An update is done after',
	    'The new version must stay up this long. The firewall rolls back by itself when it fails its health check (5 minutes by default); wait at least that long.'),
	'update_timeout' => array('updates', 'min', 60, 20, 180, 'An update fails after',
	    'When there is no result in this time. Downloading takes most of the time on slow lines.'),
	'rollout_gap_hours' => array('updates', 'h', 24, 0, 168, 'Wait between rollout rings',
	    'Time to notice a problem in one ring before the next ring updates. The default for new rollouts.'),
	'update_ufs_in_groups' => array('updates', 'bool', false, null, null, 'Include firewalls without rollback (UFS) in group updates',
	    'Off: group updates leave them out, so a failed update never needs a reinstall by surprise. You can still update one by itself.'),
	'schedule_grace' => array('schedules', 'min', 15, 2, 240, 'Run a missed schedule up to',
	    'When the controller was off at the time, a job starts when it is back if it is no later than this; otherwise it is recorded as missed.'),
	'invite_hours' => array('advanced', 'h', 24, 1, 720, 'Invitations expire after',
	    'The default when you invite a firewall (you can change it per invitation).'),
	'invite_failures' => array('advanced', 'tries', 5, 3, 20, 'Burn an invitation after',
	    'Wrong join keys. Protects against guessing; a burned invitation cannot be used again.'),
	'keep_audit' => array('advanced', 'd', 365, 30, 3650, 'Keep the audit log for',
	    'Events, Activity details and who did what. Older entries are removed once an hour.'),
	'keep_ops' => array('advanced', 'd', 90, 14, 1095, 'Keep finished actions for',
	    'Reboots, updates, backups and the like on the Activity page, with finished rollouts.'),
	'keep_alerts' => array('advanced', 'd', 90, 14, 730, 'Keep alerts for',
	    'The alert log, sent or not.'),
	'keep_enroll' => array('advanced', 'd', 30, 7, 365, 'Keep used, burned and expired invitations for',
	    'Their join keys are removed at once; this is how long the record stays.'),
	'per_page' => array('advanced', 'choice', 25, array(25, 50, 100), null, 'Rows per page in lists',
	    'Activity, Events and other lists.'),
));

/* ------------------------------------------------------------------ */
/* Pure                                                                */
/* ------------------------------------------------------------------ */

/* pure: the package settings with defaults. */
function fleet_ctl_settings_from(array $s): array {
	$port = function ($v, $d) {
		return (ctype_digit((string)$v) && ((int)$v >= 1) && ((int)$v <= 65535)) ? (int)$v : $d;
	};
	return array(
		'enable' => isset($s['enable']) && ($s['enable'] !== false) && ($s['enable'] !== ''),
		'wg_port' => $port($s['wg_port'] ?? '', 51830),
		'points' => fleet_ctl_points_from((string)($s['points'] ?? '')),
		/* The admin opens the ports by hand: Fleet adds no rules. */
		'rules_manual' => (($s['rules_manual'] ?? '') === 'on'),
	) + fleet_ctl_primary(fleet_ctl_points_from((string)($s['points'] ?? ''))) + fleet_tunables_from($s);
}

/*
 * pure: the connection points from their JSON: where firewalls reach this
 * controller. Each: iface (an assigned interface or 'tailscale', once),
 * port (enrollment, TCP) and address (what firewalls use there; empty: the
 * interface's own address, found when it is used).
 */
function fleet_ctl_points_from(string $json): array {
	$out = array();
	foreach ((array)(json_decode($json, true) ?: array()) as $p) {
		$if = is_array($p) ? (string)($p['iface'] ?? '') : '';
		if ((($if !== 'tailscale') && !fleet_conn_iface_ok($if)) || isset($out[$if])) {
			continue;
		}
		$port = (int)($p['port'] ?? 0);
		$addr = trim((string)($p['address'] ?? ''));
		$out[$if] = array('iface' => $if, 'port' => (($port >= 1) && ($port <= 65535)) ? $port : 8443,
		    'address' => (($addr !== '') && fleet_ctl_address_ok($addr)) ? $addr : '');
	}
	return array_values($out);
}

/* pure: a host name or IP address firewalls can use (no port: the point has its own). */
function fleet_ctl_address_ok(string $a): bool {
	return (strpbrk($a, ':/[] ') === false || filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) && fleet_join_valid_authority(fleet_hostport($a, 443));
}

/*
 * pure: the main connection point (the first one not on the tailnet), which
 * the tunnel endpoint, links in alerts and the standby controller use:
 * public_host (its set address; empty: found from the interface) and
 * enroll_port.
 */
function fleet_ctl_primary(array $points): array {
	$main = null;
	foreach ($points as $p) {
		if ($p['iface'] !== 'tailscale') {
			$main = $p;
			break;
		}
	}
	$main = $main ?? ($points[0] ?? null);
	return array('public_host' => (string)($main['address'] ?? ''), 'enroll_port' => (int)($main['port'] ?? 8443), 'primary' => (string)($main['iface'] ?? ''));
}

/* pure: the points JSON with $addr as the main point's address (a standby taking over); WAN when there is none. */
function fleet_ctl_points_main_address(string $json, string $addr): string {
	$points = fleet_ctl_points_from($json);
	$main = fleet_ctl_primary($points)['primary'];
	if (($main === '') || ($main === 'tailscale')) {
		array_unshift($points, array('iface' => 'wan', 'port' => 8443, 'address' => ''));
		$main = 'wan';
	}
	foreach ($points as $i => $p) {
		if ($p['iface'] === $main) {
			$points[$i]['address'] = fleet_ctl_address_ok($addr) ? $addr : '';
		}
	}
	return json_encode($points);
}

/* pure: the connection point on an interface, or null. */
function fleet_ctl_point(array $s, string $iface): ?array {
	foreach ($s['points'] as $p) {
		if ($p['iface'] === $iface) {
			return $p;
		}
	}
	return null;
}

/* pure: the tunable values with defaults; a value out of range is the default. */
function fleet_tunables_from(array $s): array {
	$out = array();
	foreach (FLEET_TUNABLES as $key => list($section, $unit, $default, $min, $max)) {
		$v = $s[$key] ?? null;
		if ($unit === 'bool') {
			/* Stored as 'on' / 'off'; not stored yet is the default. */
			$out[$key] = ($v === null || $v === '') ? $default : ($v === 'on' || $v === true);
		} elseif ($unit === 'choice') {
			$out[$key] = in_array((int)$v, $min, true) ? (int)$v : $default;
		} else {
			$out[$key] = (is_numeric($v) && ((int)$v == $v) && ((int)$v >= $min) && ((int)$v <= $max)) ? (int)$v : $default;
		}
	}
	return $out;
}

/* pure: "host:port" with IPv6 bracketed. */
function fleet_hostport(string $host, int $port): string {
	return ((strpos($host, ':') !== false) ? "[{$host}]" : $host) . ":{$port}";
}

/* pure: the nginx listen lines: every address, or only $addrs (IPv4 and IPv6 addresses of the chosen interfaces). */
function fleet_enroll_listen(array $binds): string {
	$out = '';
	foreach ($binds as list($a, $port)) {
		$line = "\t\tlisten " . fleet_hostport($a, (int)$port) . " ssl;\n";
		$out .= (strpos($out, $line) === false) ? $line : '';
	}
	return $out;
}

define('FLEET_ENROLL_SOCKET', '/var/run/fleet-enroll.socket');
define('FLEET_ENROLL_FPM_CONF', '/var/etc/fleet-enroll-fpm.conf');
define('FLEET_ENROLL_FPM_PID', '/var/run/fleet-enroll-fpm.pid');

/*
 * pure: the enrollment endpoint's own php-fpm: a few workers of its own with a time limit, so a flood of
 * join requests from the internet can never use up the WebUI's workers.
 */
function fleet_enroll_fpm_conf(): string {
	return "; FreeSense Fleet enrollment endpoint: its own php-fpm (fleet.inc)\n[global]\npid = " . FLEET_ENROLL_FPM_PID . "\nerror_log = syslog\nsyslog.facility = daemon\n" .
	    "syslog.ident = fleet-enroll\nlog_level = error\ndaemonize = yes\nprocess.max = 6\n\n" .
	    "[fleet-enroll]\nuser = root\ngroup = wheel\nlisten = " . FLEET_ENROLL_SOCKET . "\nlisten.owner = root\nlisten.group = wheel\nlisten.mode = 0600\n" .
	    "security.limit_extensions =\nenv[PATH] = /bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin\nenv[LOGNAME] = root\n" .
	    "request_terminate_timeout = 120\nphp_admin_value[memory_limit] = 256M\npm = static\npm.max_children = 4\npm.max_requests = 500\n";
}

/* pure: the enrollment nginx configuration. */
/* $binds: array(address, port) the endpoint listens on (one per connection point address). */
function fleet_enroll_nginx_conf(array $binds, string $tls, string $socket = FLEET_ENROLL_SOCKET): string {
	return "# FreeSense Fleet enrollment endpoint (fleet.inc); serves only /fleet/join/ and /fleet/standby/\n" .
	    "pid " . FLEET_ENROLL_PID . ";\nuser root wheel;\nworker_processes 1;\n" .
	    "error_log syslog:server=unix:/var/run/log,facility=local5;\n\n" .
	    "events {\n\tworker_connections 256;\n}\n\n" .
	    "http {\n\tdefault_type application/json;\n\tserver_tokens off;\n\taccess_log off;\n" .
	    "\tclient_max_body_size 64k;\n\tclient_header_timeout 10;\n\tclient_body_timeout 10;\n\tkeepalive_timeout 5;\n" .
	    "\tlimit_req_status 429;\n" .
	    /* IPv6: a client owns a whole /64, so the limit counts the /64, not each address in it. */
	    "\tmap \$remote_addr \$fleet_client {\n\t\t\"~^(?<net>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}):\" \$net;\n\t\t\"~^(?<net>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}::)\" \$net;\n\t\tdefault \$remote_addr;\n\t}\n" .
	    "\tlimit_req_zone \$fleet_client zone=fleetjoin:2m rate=2r/s;\n\n" .
	    "\tserver {\n" . fleet_enroll_listen($binds) .
	    "\t\tssl_certificate {$tls};\n\t\tssl_certificate_key {$tls};\n\t\tssl_protocols TLSv1.2 TLSv1.3;\n" .
	    "\t\tssl_session_tickets off;\n\t\tadd_header X-Content-Type-Options nosniff always;\n" .
	    "\t\tlocation ^~ /fleet/join/ {\n\t\t\tlimit_req zone=fleetjoin burst=10 nodelay;\n" .
	    "\t\t\tfastcgi_pass unix:{$socket};\n\t\t\tfastcgi_param SCRIPT_FILENAME " . FLEET_ENROLL_DOCROOT . "/index.php;\n" .
	    "\t\t\tfastcgi_param HTTP_PROXY \"\";\n\t\t\tinclude /usr/local/etc/nginx/fastcgi_params;\n\t\t}\n" .
	    "\t\tlocation ^~ /fleet/standby/ {\n\t\t\tlimit_req zone=fleetjoin burst=10 nodelay;\n" .
	    "\t\t\tfastcgi_pass unix:{$socket};\n\t\t\tfastcgi_param SCRIPT_FILENAME " . FLEET_ENROLL_DOCROOT . "/index.php;\n" .
	    "\t\t\tfastcgi_param HTTP_PROXY \"\";\n\t\t\tinclude /usr/local/etc/nginx/fastcgi_params;\n\t\t}\n" .
	    "\t\tlocation / {\n\t\t\treturn 404 '{\"error\":{\"code\":\"not_found\"}}';\n\t\t}\n\t}\n}\n";
}

/*
 * pure: the overlay rules. The controller opens every connection, so a
 * firewall may only answer: without the block, one that was taken over could
 * reach the controller and the networks behind it past all user rules.
 * Early rules: they come before "Block all IPv6", so the IPv6 overlay works
 * when "Allow IPv6" is off.
 */
function fleet_ctl_early_rules(array $s): string {
	if (!$s['enable']) {
		return '';
	}
	return "block in quick on " . FLEET_CTL_IF . " all label \"USER_RULE: FreeSense Fleet overlay\"\n" .
	    "pass out quick on " . FLEET_CTL_IF . " all keep state label \"USER_RULE: FreeSense Fleet overlay out\"\n";
}

/* pure: a box's state from its consecutive missed polls. */
/*
 * pure: a firewall's state from how long it has not answered. Based on time,
 * not missed checks, so a shorter interval does not make boxes flap.
 */
function fleet_box_state_for(int $silent, int $interval): string {
	if ($silent >= max(60 * fleet_opt('silent_offline'), 10 * $interval)) {
		return 'offline';
	}
	return ($silent >= max(60 * fleet_opt('silent_degraded'), 3 * $interval)) ? 'degraded' : 'online';
}

/*
 * pure: a firewall's state after a check it did not answer. $was: its state before. Silence never makes a
 * firewall look better than it was: one that was offline before the controller restarted stays offline until
 * it answers, and one that has not answered yet is not online.
 */
function fleet_box_state_silent(string $was, int $silent, int $interval): string {
	$rank = array('online' => 0, 'degraded' => 1, 'offline' => 2);
	$now = fleet_box_state_for($silent, $interval);
	if (($was === 'new') && ($now === 'online')) {
		return 'new';
	}
	return (($rank[$was] ?? 0) > $rank[$now]) ? $was : $now;
}

function fleet_box_state(int $misses): string {
	if ($misses >= FLEET_MISSES_OFFLINE) {
		return 'offline';
	}
	return ($misses >= FLEET_MISSES_DEGRADED) ? 'degraded' : 'online';
}

/*
 * pure: the dashboard's view of the fleet from the box rows and the number
 * of boxes waiting for approval. Boxes are ordered worst state first, then
 * by label; nothing secret (API keys, certificates) leaves this function.
 * $groups: node_id => the firewall's groups (fleet_groups_by_box()).
 * $ops: node_id => the operation shown on its tile (fleet_ops_for_tiles()).
 */
function fleet_dashboard_data(array $rows, int $pending, int $now, array $groups = array(), array $ops = array(), array $activity = array()): array {
	$rank = array('offline' => 0, 'degraded' => 1, 'new' => 2, 'online' => 3);
	$boxes = array();
	$counts = array('online' => 0, 'degraded' => 0, 'offline' => 0, 'new' => 0, 'unprotected' => 0);
	$last_check = 0;
	$policy_fails = array();
	foreach (fleet_db()->query("SELECT node_id, COUNT(*) AS n FROM compliance WHERE state = 'fail' GROUP BY node_id")->fetchAll() as $pf) {
		$policy_fails[$pf['node_id']] = (int)$pf['n'];
	}
	foreach ($rows as $r) {
		$st = json_decode((string)($r['status'] ?? ''), true) ?: array();
		$state = isset($rank[$r['state']]) ? $r['state'] : 'new';
		$protected = isset($st['rollback_protection']) ? (bool)$st['rollback_protection'] : null;
		$counts[$state]++;
		if ($protected === false) {
			$counts['unprotected']++;
		}
		$last_check = max($last_check, (int)$r['last_seen']);
		$boxes[] = array(
			'id' => (string)$r['node_id'],
			'label' => (string)$r['label'],
			'host' => (string)($st['hostname'] ?? $r['name']),
			'state' => $state,
			'version' => (string)($st['version'] ?? ''),
			'overlay' => (string)$r['overlay'],
			'role' => (string)$r['role'],
			'rollback' => $protected,
			'carp' => (string)($st['carp'] ?? 'none'),
			'breakglass' => !empty($st['breakglass']),
			'seen' => $r['last_seen'] ? (int)$r['last_seen'] : null,
			'backup' => !empty($r['last_backup']) ? (int)$r['last_backup'] : null,
			'groups' => $groups[(string)$r['node_id']] ?? array(),
			'op' => $ops[(string)$r['node_id']] ?? null,
			'update' => fleet_update_verdict(json_decode((string)($r['update_info'] ?? ''), true) ?: null),
			'policy' => (int)($policy_fails[(string)$r['node_id']] ?? 0),
			'managed' => ($r['role'] ?? '') === 'managed',
			'problem' => ($state === 'online') ? '' : (string)$r['error'],
		);
	}
	usort($boxes, function ($a, $b) use ($rank) {
		return array($rank[$a['state']], strtolower($a['label'])) <=> array($rank[$b['state']], strtolower($b['label']));
	});
	$total = count($boxes);
	$attention = $counts['offline'] + $counts['degraded'];
	$counts['policy'] = count(array_filter($boxes, function ($b) { return $b['policy'] > 0; }));
	if ($total === 0) {
		$headline = 'No firewalls yet';
	} elseif ($attention === 0) {
		$headline = ($total === 1) ? 'The firewall is online' : "All {$total} firewalls are online";
		if ($counts['policy'] > 0) {
			$headline .= sprintf('; %d %s a policy rule', $counts['policy'], ($counts['policy'] === 1) ? 'fails' : 'fail');
		}
	} else {
		$headline = "{$attention} of {$total} " . (($total === 1) ? 'firewall needs' : 'firewalls need') . ' attention';
	}
	return array('headline' => $headline, 'total' => $total, 'counts' => $counts + array('pending' => $pending),
	    'boxes' => $boxes, 'checked' => $last_check ?: null, 'now' => $now, 'activity' => $activity);
}

/* ------------------------------------------------------------------ */
/* Settings and tunnel                                                 */
/* ------------------------------------------------------------------ */

function fleet_ctl_settings(): array {
	$s = fleet_ctl_settings_from((array)config_get_path('installedpackages/fleet/config/0', []));
	if (($s['public_host'] === '') && ($s['primary'] !== '')) {
		$s['public_host'] = fleet_ctl_point_address(array('iface' => $s['primary'], 'address' => ''));
	}
	return $s;
}

/*
 * The address firewalls use at a connection point: the one set, else a
 * dynamic DNS name on that interface, the tailnet address, or the
 * interface's own IP address ('' when it has none).
 */
function fleet_ctl_point_address(array $p): string {
	if ($p['address'] !== '') {
		return $p['address'];
	}
	if ($p['iface'] === 'tailscale') {
		return function_exists('fleet_ts_controller_address') ? (string)fleet_ts_controller_address() : '';
	}
	foreach ((array)config_get_path('dyndnses/dyndns', array()) as $d) {
		if (is_array($d) && isset($d['enable']) && (($d['interface'] ?? '') === $p['iface']) && (($d['host'] ?? '') !== '')) {
			$h = (string)$d['host'];
			$name = (strpos($h, '.') !== false) ? $h : $h . ((($d['domainname'] ?? '') !== '') ? '.' . $d['domainname'] : '');
			if (fleet_ctl_address_ok($name)) {
				return $name;
			}
		}
	}
	$ip = function_exists('get_interface_ip') ? (string)(get_interface_ip($p['iface']) ?: '') : '';
	return is_ipaddr($ip) ? $ip : '';
}

/* One tunable value (defaults where there is no configuration, as in the tests). */
function fleet_opt(string $key) {
	static $cache = null;
	if ($cache === null) {
		$cache = function_exists('config_get_path') ? fleet_ctl_settings() : fleet_tunables_from(array());
	}
	return $cache[$key] ?? fleet_tunables_from(array())[$key];
}

function fleet_ctl_exec(array $argv): array {
	$p = @proc_open($argv, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
	if (!is_resource($p)) {
		return array(127, '');
	}
	$out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	return array(proc_close($p), trim($out));
}

/* The controller's WireGuard public key (32 raw bytes); creates the key pair once. */
function fleet_ctl_wg_public(): string {
	$priv = trim(fleet_secret_file('wg.key', function () {
		return trim((string)shell_exec('/usr/bin/wg genkey')) . "\n";
	}));
	$p = proc_open(array('/usr/bin/wg', 'pubkey'), array(0 => array('pipe', 'r'), 1 => array('pipe', 'w')), $pipes);
	fwrite($pipes[0], $priv . "\n");
	fclose($pipes[0]);
	$pub = trim((string)stream_get_contents($pipes[1]));
	fclose($pipes[1]);
	proc_close($p);
	return (string)base64_decode($pub);
}

/* Add or refresh one box's peer on the controller's tunnel. */
function fleet_ctl_peer_add(array $box): void {
	fleet_ctl_exec(array('/usr/bin/wg', 'set', FLEET_CTL_IF, 'peer', $box['wg_pub'], 'allowed-ips', $box['overlay'] . '/128'));
	fleet_ctl_exec(array('/sbin/route', '-n', 'add', '-inet6', $box['overlay'] . '/128', '-interface', FLEET_CTL_IF));
}

/* Take one box's peer off the controller's tunnel. */
function fleet_ctl_peer_remove(array $box): void {
	fleet_ctl_exec(array('/usr/bin/wg', 'set', FLEET_CTL_IF, 'peer', $box['wg_pub'], 'remove'));
	fleet_ctl_exec(array('/sbin/route', '-n', 'delete', '-inet6', $box['overlay'] . '/128', '-interface', FLEET_CTL_IF));
}

/*
 * Bring the controller's tunnel up with every box as a peer. An existing
 * interface is kept and only reconfigured: destroying it would drop every
 * box's session until its next handshake (up to about 3 minutes).
 */
function fleet_ctl_tunnel_up(array $s): ?string {
	fleet_ctl_wg_public();
	$addr = fleet_overlay_host((string)fleet_setting('overlay_prefix'), 1);
	list($exists) = fleet_ctl_exec(array('/sbin/ifconfig', FLEET_CTL_IF));
	foreach (array_merge(($exists === 0) ? array() : array(array('/sbin/ifconfig', 'wg', 'create', 'name', FLEET_CTL_IF)), array(
		array('/usr/bin/wg', 'set', FLEET_CTL_IF, 'private-key', FLEET_DATA . '/wg.key', 'listen-port', (string)$s['wg_port']),
		array('/sbin/ifconfig', FLEET_CTL_IF, 'inet6', $addr, 'prefixlen', '128'),
		array('/sbin/ifconfig', FLEET_CTL_IF, 'mtu', '1380', 'up'),
	)) as $argv) {
		list($rc, $out) = fleet_ctl_exec($argv);
		if ($rc !== 0) {
			return basename($argv[0]) . ': ' . $out;
		}
	}
	foreach (fleet_db()->query('SELECT * FROM boxes') as $box) {
		fleet_ctl_peer_add($box);
	}
	return null;
}

function fleet_ctl_enroll_stop(): void {
	if (is_file(FLEET_ENROLL_PID)) {
		killbypid(FLEET_ENROLL_PID, 5);
		@unlink(FLEET_ENROLL_PID);
	}
	if (is_file(FLEET_ENROLL_FPM_PID)) {
		killbypid(FLEET_ENROLL_FPM_PID, 5);
		@unlink(FLEET_ENROLL_FPM_PID);
	}
}

/* Is the process of a pid file alive? */
function fleet_ctl_pid_alive(string $file): bool {
	$pid = is_file($file) ? (int)trim((string)file_get_contents($file)) : 0;
	return ($pid > 0) && (posix_kill($pid, 0) || (posix_get_last_error() === 1));
}

/* pure: what the enrollment endpoint lacks, from which of its two processes run: '' when both do. */
function fleet_ctl_enroll_missing(bool $web, bool $php): string {
	return ($web && $php) ? '' : ((!$web && !$php) ? gettext('not running') : ($web ? gettext('its PHP process stopped') : gettext('its web server stopped')));
}

/* The minute poll: start the enrollment endpoint again when a part of it died. Nothing to do before any connection point has an address. */
function fleet_ctl_enroll_watch(): void {
	$s = fleet_ctl_settings();
	$missing = fleet_ctl_enroll_missing(fleet_ctl_pid_alive(FLEET_ENROLL_PID), fleet_ctl_pid_alive(FLEET_ENROLL_FPM_PID));
	if (($missing === '') || empty(fleet_ctl_listen_binds($s))) {
		return;
	}
	$err = fleet_ctl_enroll_start($s);
	logger(LOG_WARNING, localize_text('FreeSense Fleet: the enrollment endpoint was started again (%s)%s', $missing, ($err === null) ? '' : ": {$err}"));
	if ($err !== null) {
		throw new RuntimeException("The enrollment endpoint did not start: {$err}");
	}
}

/* The errors of the poll's stages in the last 24 hours: stage => array(time, text), newest first. */
function fleet_poll_errors(int $now): array {
	$out = array();
	foreach (fleet_db()->query("SELECT name, value FROM settings WHERE name LIKE 'poll_error_%'")->fetchAll() as $r) {
		$e = json_decode((string)$r['value'], true) ?: array();
		if (($now - (int)($e['time'] ?? 0)) < 86400) {
			$out[substr((string)$r['name'], strlen('poll_error_'))] = array((int)$e['time'], (string)($e['text'] ?? ''));
		}
	}
	uasort($out, function ($a, $b) { return $b[0] <=> $a[0]; });
	return $out;
}

/*
 * The self-check: everything firewalls need to reach and trust this
 * controller. Each item: {title, state (pass|warn|block|info), text, fix,
 * fix_label}; fix is a safe repair the page offers.
 */
function fleet_selfcheck(array $s): array {
	$out = array();
	$add = function (string $title, string $state, string $text, string $fix = '', string $fix_label = '') use (&$out) {
		$out[] = array('title' => $title, 'state' => $state, 'text' => $text, 'fix' => $fix, 'fix_label' => $fix_label);
	};
	if (!$s['enable']) {
		$add(gettext('Controller'), 'block', gettext('Fleet is switched off (Settings > Controller).'));
		return $out;
	}
	$missing = fleet_ctl_enroll_missing(fleet_ctl_pid_alive(FLEET_ENROLL_PID), fleet_ctl_pid_alive(FLEET_ENROLL_FPM_PID));
	$running = ($missing === '');
	$add(gettext('Enrollment endpoint'), $running ? 'pass' : 'block', $running ? sprintf(gettext('Listening on %s.'), implode(', ', array_map(function ($b) { return fleet_hostport($b[0], $b[1]); }, fleet_ctl_listen_binds($s)))) :
	    sprintf(gettext('Firewalls cannot join: %s. The status poll starts it again within a minute.'), $missing),
	    $running ? '' : 'restart', gettext('Start it'));
	$host = $s['public_host'];
	$resolved = is_ipaddr($host) ? array($host) : (array)@gethostbynamel($host);
	$add(gettext('Public address'), empty($resolved) ? 'block' : 'pass', empty($resolved) ? sprintf(gettext('%s does not resolve. Check the name in Settings > Controller.'), $host) :
	    sprintf(gettext('%1$s is %2$s.'), $host, implode(', ', $resolved)));
	$tls = @openssl_x509_parse((string)@file_get_contents(FLEET_DATA . '/tls.pem'));
	$left = is_array($tls) ? (int)$tls['validTo_time_t'] - time() : null;
	$add(gettext('Certificate'), ($left === null) ? 'block' : (($left < 30 * 86400) ? 'warn' : 'pass'), ($left === null) ? gettext('The enrollment certificate cannot be read.') :
	    sprintf(gettext('Valid until %1$s. Firewalls pin it, so it is never replaced by itself.'), date('Y-m-d', (int)$tls['validTo_time_t'])));
	$chk = json_decode((string)fleet_setting('access_check', '{}'), true) ?: array();
	$probe = $chk['probe'] ?? null;
	$add(gettext('Ports from outside'), empty($chk) || ($probe === null) ? 'info' : (!empty($probe['open']) ? 'pass' : 'block'),
	    empty($chk) || ($probe === null) ? gettext('Not tested yet: a firewall in the fleet tries the enrollment port from outside ("Test the ports from outside").') :
	    (!empty($probe['open']) ? sprintf(gettext('The enrollment port answered %1$s from %2$s.'), date('Y-m-d H:i', (int)$chk['checked']), $probe['from']) :
	    sprintf(gettext('The enrollment port did not answer from %1$s: %2$s'), $probe['from'], $probe['error'])));
	if ($s['rules_manual']) {
		$add(gettext('Firewall rules'), 'info', gettext('You manage the rules yourself: TCP enrollment and UDP tunnel ports to this firewall must be open.'));
	} else {
		$want = fleet_access_rule_set_now();
		$have = array_values(array_filter((array)config_get_path('filter/rule', array()), function ($r) { return is_array($r) && !empty($r['fleet_auto']); }));
		$ok = ($have == array_values($want['rules']));
		$add(gettext('Firewall rules'), $ok ? 'pass' : 'warn', $ok ? sprintf(gettext('%d rules under Firewall > Rules > Floating, kept by Fleet.'), count($have)) :
		    gettext('Fleet\'s rules in the configuration differ from what they should be (changed by hand, or a restore).'), $ok ? '' : 'rules', gettext('Write them again'));
	}
	$boxes = (int)fleet_db()->query('SELECT COUNT(*) FROM boxes')->fetchColumn();
	list(, $hs) = fleet_ctl_exec(array('/usr/bin/wg', 'show', FLEET_CTL_IF, 'latest-handshakes'));
	$recent = 0;
	foreach (explode("\n", (string)$hs) as $l) {
		$f = preg_split('/\s+/', trim($l));
		$recent += ((count($f) === 2) && ((int)$f[1] > time() - 300)) ? 1 : 0;
	}
	$add(gettext('Tunnel'), ($boxes === 0) ? 'info' : (($recent > 0) ? 'pass' : 'block'), ($boxes === 0) ? gettext('No firewall has joined yet.') :
	    sprintf(gettext('%1$d of %2$d firewalls spoke over the tunnel in the last 5 minutes.'), $recent, $boxes), (($boxes > 0) && ($recent === 0)) ? 'restart' : '', gettext('Restart the tunnel'));
	/* The status poll: does it reach every firewall in time, and does every part of it work? */
	$behind = (int)fleet_db()->query('SELECT COUNT(*) FROM boxes WHERE checked < ' . (time() - 300))->fetchColumn();
	$add(gettext('Status checks'), ($behind === 0) ? 'pass' : 'warn', ($behind === 0) ? gettext('Every firewall was checked in the last 5 minutes.') :
	    sprintf(gettext('%d firewalls were not checked in the last 5 minutes, so what Fleet shows for them may be old. Raise "Check at once at most" in Settings > Monitoring.'), $behind));
	foreach (array_slice(fleet_poll_errors(time()), 0, 5, true) as $stage => list($when, $text)) {
		$add(sprintf(gettext('Background task "%s"'), $stage), 'warn', sprintf(gettext('Failed at %1$s: %2$s'), date('Y-m-d H:i', $when), $text));
	}
	list($tsp, $tsa) = fleet_ts_join_ready();
	$add(gettext('Tailscale'), empty($tsp) ? 'pass' : 'info', empty($tsp) ? sprintf(gettext('Ready: %s in the tailnet; firewalls can join over Tailscale.'), $tsa) :
	    gettext('Not set up (optional): ') . implode(' ', array_map('gettext', $tsp)));
	return $out;
}

/* The addresses of the chosen interfaces (none: listen on every address). */
function fleet_ctl_listen_binds(array $s): array {
	$out = array();
	foreach ($s['points'] as $p) {
		if ($p['iface'] === 'tailscale') {
			$ts = function_exists('fleet_ts_controller_address') ? fleet_ts_controller_address() : null;
			$addrs = ($ts !== null) ? array($ts) : array();
		} else {
			$addrs = array(get_interface_ip($p['iface']), get_interface_ipv6($p['iface']));
		}
		foreach ($addrs as $a) {
			if (is_string($a) && ($a !== '') && is_ipaddr($a)) {
				$out[] = array($a, $p['port']);
			}
		}
	}
	return $out;
}

/*
 * The address a firewall uses to reach this controller for an invitation:
 * array of 'host:port'. Tunnel: the public address; Tailscale: the
 * tailnet address; direct: the interface's address (or the one set for it).
 */
function fleet_invite_authority(array $s, string $method, string $iface): string {
	if ($method === 'tailscale') {
		$p = fleet_ctl_point($s, 'tailscale');
		if ($p === null) {
			throw new InvalidArgumentException('Add a Tailscale connection point (Settings > Controller).');
		}
		list($problems, $ts) = fleet_ts_join_ready();
		if (!empty($problems)) {
			throw new InvalidArgumentException(implode(' ', $problems));
		}
		return fleet_hostport(($p['address'] !== '') ? $p['address'] : $ts, $p['port']);
	}
	if ($method === 'direct') {
		$p = fleet_ctl_point($s, $iface);
		if (($p === null) || in_array($iface, array('wan', 'tailscale'), true)) {
			throw new InvalidArgumentException('Choose an internal connection point for a direct connection (not WAN or Tailscale).');
		}
	} else {
		$p = fleet_ctl_point($s, $s['primary']);
		if (($p === null) || ($p['iface'] === 'tailscale')) {
			throw new InvalidArgumentException('Add a connection point firewalls reach over the internet (Settings > Controller).');
		}
	}
	$host = fleet_ctl_point_address($p);
	if ($host === '') {
		throw new InvalidArgumentException('That connection point has no address yet.');
	}
	return fleet_hostport($host, $p['port']);
}

function fleet_ctl_enroll_start(array $s): ?string {
	fleet_ctl_enroll_stop();
	$tls = FLEET_DATA . '/tls.pem';
	$binds = fleet_ctl_listen_binds($s);
	if (empty($binds)) {
		return 'no connection point has an address yet: firewalls cannot join';
	}
	file_put_contents(FLEET_ENROLL_FPM_CONF, fleet_enroll_fpm_conf());
	list($rc, $out) = fleet_ctl_exec(array('/usr/local/sbin/php-fpm', '-y', FLEET_ENROLL_FPM_CONF, '-R'));
	if ($rc !== 0) {
		return 'php-fpm for enrollment: ' . $out;
	}
	file_put_contents(FLEET_ENROLL_CONF, fleet_enroll_nginx_conf($binds, $tls, FLEET_ENROLL_SOCKET));
	list($rc, $out) = fleet_ctl_exec(array('/usr/local/sbin/nginx', '-c', FLEET_ENROLL_CONF));
	return ($rc === 0) ? null : 'nginx: ' . $out;
}

/* ------------------------------------------------------------------ */
/* Package hooks                                                       */
/* ------------------------------------------------------------------ */

/* Apply the settings: data, keys, tunnel, enrollment endpoint, rules. Returns the problems found. */
function fleet_sync_config(): array {
	$s = fleet_ctl_settings();
	$problems = array();
	if (!$s['enable']) {
		fleet_ctl_enroll_stop();
		fleet_ctl_exec(array('/sbin/ifconfig', FLEET_CTL_IF, 'destroy'));
		/* Its rules and aliases go with it. */
		if (fleet_access_sync_config()) {
			filter_configure();
		}
		return $problems;
	}
	$err = fleet_data_prepare();
	if ($err !== null) {
		return array($err);
	}
	fleet_controller_init();
	/* What the enrollment endpoint needs without reading config.xml. */
	fleet_setting_set('wg_public', base64_encode(fleet_ctl_wg_public()));
	fleet_setting_set('wg_endpoint', fleet_hostport($s['public_host'], $s['wg_port']));
	foreach (array(fleet_ctl_tunnel_up($s), fleet_ctl_enroll_start($s)) as $err) {
		if ($err !== null) {
			$problems[] = $err;
			logger(LOG_ERR, localize_text('FreeSense Fleet: %s', $err));
		}
	}
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-poll', true, '*', '*', '*', '*', '*', 'root');
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-alerts', true, '*', '*', '*', '*', '*', 'root');
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-backup nightly', true, '17', '3', '*', '*', '*', 'root');
	fleet_access_sync_config();
	filter_configure();
	return $problems;
}

function fleet_generate_rules(string $type): string {
	switch ($type) {
	case 'filter':
		/* The tailnet is no assigned interface: its pass rules come from here (the rest are Fleet's rules in the configuration). */
		return fleet_access_tailnet_rules(fleet_ctl_settings());
	case 'pfearly':
		return fleet_ctl_early_rules(fleet_ctl_settings());
	}
	return '';
}

function fleet_remove_config(): void {
	fleet_ctl_enroll_stop();
	/* Fleet's rules and aliases leave with the package. */
	if (fleet_access_config_apply(array('aliases' => array(), 'rules' => array()))) {
		write_config('FreeSense Fleet removed: its firewall rules and aliases are removed.');
		filter_configure();
	}
	fleet_ctl_exec(array('/sbin/ifconfig', FLEET_CTL_IF, 'destroy'));
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-poll', false);
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-alerts', false);
	install_cron_job('/usr/local/bin/php /usr/local/sbin/freesense-fleet-backup nightly', false);
	/* The data directory stays: removing the package must never delete a fleet. */
}

/* ------------------------------------------------------------------ */
/* Status poll                                                         */
/* ------------------------------------------------------------------ */

/*
 * pure: what the dashboard says when a box does not answer. The join client's
 * errors speak from the box's side ("the controller is unreachable"); here
 * the controller is the one asking.
 */
function fleet_poll_problem(string $code, string $message): string {
	$reason = preg_match('/\(([^)]+)\)/', $message, $m) ? " ({$m[1]})" : '';
	switch ($code) {
	case 'E105':
		return "FLEET-E105: The box did not answer over the tunnel{$reason}. Check that it is powered on and online.";
	case 'E101':
		return 'FLEET-E101: The box answered with a different certificate. Check it before trusting it again.';
	}
	return "FLEET-{$code}: {$message}";
}

/*
 * pure: an audit line about one box as (what happened, details) for its
 * event list: the box's own ID and label are left out.
 */
function fleet_event_text(string $node_id, string $action, string $detail): array {
	$rest = trim((string)preg_replace('/^' . preg_quote($node_id, '/') . '(\s*\([^)]*\))?:?\s*/', '', $detail));
	switch ($action) {
	case 'joined':
		return array('Joined the fleet', preg_replace('/^at\s+/', 'tunnel address ', $rest));
	case 'state':
		if (preg_match('/^(\w+) -> (\w+)(?: \((.*)\))?$/s', $rest, $m)) {
			return array(ucfirst($m[1]) . ' to ' . $m[2], (string)($m[3] ?? ''));
		}
		break;
	case 'handoff':
		return array('Opened the WebUI', preg_replace('/^WebUI\s+/', '', $rest));
	case 'backup':
		return array('Backed up', preg_replace(array('/, [0-9a-f]{12}$/', '/^Backed up /'), '', $rest));
	case 'backup_failed':
		return array('Backup failed', $rest);
	case 'restore':
		return array('Restored a backup', preg_replace('/^backup of /', 'from ', $rest));
	case 'restore_failed':
		return array('Restore failed', $rest);
	case 'reboot':
		return array('Rebooted', 'by the controller');
	case 'update':
		return array('Update started', $rest);
	case 'update_done':
		return array('Updated', $rest);
	case 'update_failed':
		return array('Update failed', $rest);
	case 'policy':
		return array('Policy', $rest);
	case 'template':
		return array('Template', $rest);
	case 'users':
		return array('Users', $rest);
	case 'factory':
		return array('Deployment Factory', $rest);
	case 'policy_exception':
		return array('Policy exception', $rest);
	case 'replicas':
		return array('Backup copies', $rest);
	case 'recovery_key':
		return array('Recovery key', $rest);
	case 'recover':
		return array('Fleet recovered', $rest);
	case 'backup_verify':
		return array('Backups tested', $rest);
	case 'backup_set':
		return array('Backup set', $rest);
	case 'backup_prune':
		return array('Old backups removed', $rest);
	case 'backup_pin':
		return array('Backup pinned', $rest);
	case 'schedule':
		return array('Schedule', $rest);
	case 'rollout':
		return array('Rollout', $rest);
	case 'window':
		return array('Maintenance window', $rest);
	case 'reboot_group':
		return array('Group reboot', $rest);
	case 'reboot_done':
		return array('Back online', preg_replace('/^Back online /', '', $rest));
	case 'reboot_failed':
		return array('Reboot failed', $rest);
	case 'service':
		return array('Service', $rest);
	case 'removed':
		return array('Removed from the fleet', $rest);
	case 'states_reset':
		return array('State table reset', '');
	case 'groups':
		return array('Groups changed', $rest);
	case 'backup_download':
		return array('Downloaded a backup', preg_replace('/^backup of /', 'from ', $rest));
	}
	return array(ucfirst($action), $rest);
}

/* pure: how the controller reaches a box's API: its overlay address, pinned to its certificate. */
function fleet_box_target(array $box): array {
	return array('host' => $box['overlay'], 'port' => FLEET_NODE_API_PORT_DEFAULT,
	    'authority' => fleet_hostport($box['overlay'], FLEET_NODE_API_PORT_DEFAULT), 'cert_sha256' => $box['cert_sha256']);
}

/* One box row, or null. */
function fleet_box_get(string $node_id): ?array {
	$q = fleet_db()->prepare('SELECT * FROM boxes WHERE node_id = ?');
	$q->execute(array($node_id));
	$row = $q->fetch();
	return is_array($row) ? $row : null;
}

/*
 * pure: the URL that signs the browser in on a box. Only a WebGUI address
 * the box itself reported, and only a handoff path, so the controller can
 * never be used to send a browser somewhere else.
 */
function fleet_handoff_url(array $status, string $base, string $path): ?string {
	if (!in_array($base, array_column((array)($status['webgui'] ?? array()), 'url'), true)) {
		return null;
	}
	if (!preg_match('#^/\?fleet_handoff=[A-Za-z0-9_-]{43}$#D', $path)) {
		return null;
	}
	/* The one-time token travels in the address: only over https, to a plain host (no user@ part that could hide the real one). */
	if (!preg_match('#^https://[A-Za-z0-9.\[\]:-]+(:\d+)?/?$#D', $base)) {
		return null;
	}
	return $base . $path;
}

/*
 * Ask a box for a one-time sign-in to its WebGUI as $user. Returns the path
 * to open on the box, or throws RuntimeException with a message for the admin.
 */
function fleet_box_handoff(array $box, string $user, string $operator): string {
	$key = (string)fleet_unseal((string)$box['api_key'], fleet_master_key());
	try {
		list($code, $json) = fleet_http_pinned(fleet_box_target($box), 'POST', '/api/v1/auth/handoff',
		    array('user' => $user, 'operator' => $operator, 'seconds' => 60), $key);
	} catch (FleetJoinError $e) {
		throw new RuntimeException(fleet_poll_problem($e->fleet_code, $e->getMessage()));
	}
	if (($code === 201) && is_string($json['data']['path'] ?? null)) {
		return $json['data']['path'];
	}
	throw new RuntimeException((string)($json['error']['message'] ?? "The box answered HTTP {$code}."));
}

/*
 * Poll one box and, on a deep pass (once a minute), look at its update channel and whether a quiet
 * changed configuration needs a backup. Returns array(state, due): its state and whether a backup is due.
 */
function fleet_poll_one(array $box, int $interval, bool $deep): array {
	$state = fleet_poll_box($box, time(), $interval);
	$due = false;
	if (($state === 'online') && $deep) {
		fleet_db()->prepare('UPDATE boxes SET deep_at = ? WHERE node_id = ?')->execute(array(time(), $box['node_id']));
		/* Now and then: is an update available? (the box checks its own channel) */
		$info = fleet_update_info($box);
		if (($box['role'] === 'managed' || $box['role'] === 'monitor') && (($info === null) || (time() - (int)$info['checked'] >= 3600 * fleet_opt('update_check_hours')))) {
			fleet_update_check($box);
		}
		/* A changed configuration that has been quiet for a while gets a backup. */
		$status = json_decode((string)(fleet_box_get($box['node_id'])['status'] ?? ''), true) ?: array();
		$due = fleet_backup_due(fleet_backup_latest($box['node_id']), $status, time()) && fleet_backup_retry_ok($box, time());
	}
	return array('state' => $state, 'due' => $due);
}

/*
 * Poll many boxes, $parallel at a time, each in its own process, so firewalls that do not answer wait
 * for their timeouts side by side instead of one after the other. As one finishes the next starts, so a slow
 * firewall holds up one place, not its whole group; the ones asked longest ago go first, so a round that runs
 * out of time never leaves out the same firewalls twice. A process that is still running at $deadline is
 * ended. $deep: also the full check (updates, backups), for each firewall about once a minute. With $parallel 1 (or when processes cannot be started) the boxes are polled
 * here, one by one. $command: the program that polls one box, given the node id, the interval and
 * 1 or 0 for a deep pass; it prints fleet_poll_one()'s answer as JSON. Returns node id => array(state, due).
 */
function fleet_poll_many(array $boxes, int $interval, bool $deep, int $parallel, int $deadline, ?array $command = null): array {
	$command = $command ?? array('/usr/local/bin/php', '/usr/local/sbin/freesense-fleet-poll', 'one');
	$out = array();
	$last = array();
	foreach ($boxes as $box) {
		$last[$box['node_id']] = (int)($box['checked'] ?? 0);
	}
	$queue = fleet_oldest_first(array_values($boxes), $last);
	$full = function (array $box) use ($deep): bool {
		return $deep && ((time() - (int)($box['deep_at'] ?? 0)) >= 50);
	};
	$serial = function (array $box) use ($interval, $full, &$out): void {
		try {
			$out[$box['node_id']] = fleet_poll_one($box, $interval, $full($box));
		} catch (Throwable $e) {
			error_log("Fleet: polling {$box['node_id']} failed: " . $e->getMessage());
			$out[$box['node_id']] = array('state' => (string)$box['state'], 'due' => false);
		}
	};
	if ($parallel <= 1) {
		foreach ($queue as $box) {
			if (time() < $deadline) {
				$serial($box);
			}
		}
		return $out;
	}
	$procs = array();
	while (!empty($procs) || (!empty($queue) && (time() < $deadline))) {
		while (!empty($queue) && (count($procs) < $parallel) && (time() < $deadline)) {
			$box = array_shift($queue);
			$p = proc_open(array_merge($command, array($box['node_id'], (string)$interval, $full($box) ? '1' : '0')), array(1 => array('pipe', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
			if (!is_resource($p)) {
				$serial($box);
				continue;
			}
			stream_set_blocking($pipes[1], false);
			$procs[$box['node_id']] = array($p, $pipes[1], '', $box, time());
		}
		if (empty($procs)) {
			continue;
		}
		$read = array_map(function ($x) { return $x[1]; }, $procs);
		$w = $e = null;
		if (@stream_select($read, $w, $e, 1) > 0) {
			foreach ($procs as $node => $x) {
				if (in_array($x[1], $read, true)) {
					$procs[$node][2] .= (string)fread($x[1], 65536);
				}
			}
		}
		foreach ($procs as $node => $x) {
			$ended = feof($x[1]);
			if (!$ended && (time() < $deadline)) {
				continue;
			}
			if (!$ended) {
				proc_terminate($x[0]);
			}
			$answer = json_decode(trim($x[2] . (string)stream_get_contents($x[1])), true);
			fclose($x[1]);
			proc_close($x[0]);
			unset($procs[$node]);
			if (is_array($answer) && isset($answer['state'])) {
				$out[$node] = array('state' => (string)$answer['state'], 'due' => !empty($answer['due']));
				continue;
			}
			$out[$node] = array('state' => (string)$x[3]['state'], 'due' => false);
			/* It had its time and did not answer: that is a missed check, or a firewall that hangs would keep its last state for ever. */
			if (!$ended && ((time() - $x[4]) >= FLEET_POLL_CUT)) {
				$out[$node]['state'] = fleet_poll_result($x[3], null, 'FLEET-E105: The box did not answer in time.', time(), $interval);
			}
		}
	}
	return $out;
}

/* Poll one box; returns its new state. */
function fleet_poll_box(array $box, int $now, int $interval = 60): string {
	$key = fleet_unseal((string)$box['api_key'], fleet_master_key());
	$status = null;
	$error = '';
	try {
		/* Over the firewall's path when it has one (that also checks the path), otherwise over the tunnel. */
		list($code, $json) = fleet_conn_call($box, 'GET', '/api/v1/management/status', null, (string)$key);
		if (($code === 200) && is_array($json['data'] ?? null)) {
			$status = $json['data'];
			/* Every list page decodes the status of every firewall. */
			if (strlen((string)json_encode($status)) > 1048576) {
				$status = null;
				$error = 'The status is too large';
			}
		} else {
			$error = "HTTP {$code} " . (string)($json['error']['code'] ?? '');
		}
	} catch (FleetJoinError $e) {
		$error = fleet_poll_problem($e->fleet_code, $e->getMessage());
	}
	return fleet_poll_result($box, $status, $error, $now, $interval);
}

/*
 * The poll starts: when none ran for a while the controller itself was away (a restart, an update), and a
 * firewall's silence counts from now. Without this a restart would report the whole fleet offline before the
 * tunnels are up again. Called again at the end, so a poll that took long is no gap.
 */
function fleet_poll_alive(int $now): void {
	if (($now - (int)fleet_setting('poll_alive', '0')) > FLEET_POLL_GAP) {
		fleet_setting_set('poll_resumed', (string)$now);
	}
	fleet_setting_set('poll_alive', (string)$now);
}

/* Record what a check of one box gave ($status null: no answer, $error says why); returns its new state. */
function fleet_poll_result(array $box, ?array $status, string $error, int $now, int $interval): string {
	$misses = ($status === null) ? ((int)$box['misses'] + 1) : 0;
	$silent = $now - max((int)($box['last_seen'] ?: $box['joined']), (int)fleet_setting('poll_resumed', '0'));
	$state = ($status === null) ? fleet_box_state_silent((string)$box['state'], $silent, $interval) : 'online';
	$st = fleet_db()->prepare('UPDATE boxes SET misses = ?, state = ?, last_seen = COALESCE(?, last_seen), status = COALESCE(?, status), error = ?, checked = ? WHERE node_id = ?');
	$st->execute(array($misses, $state, ($status === null) ? null : $now, ($status === null) ? null : json_encode($status), $error, $now, $box['node_id']));
	if ($st->rowCount() === 0) {
		/* Removed from the fleet while it was asked: nothing about it is recorded any more. */
		return $state;
	}
	if (($status !== null) && empty($box['last_seen'])) {
		/* The first answer: the join worked, so its key material is not needed for another try. */
		fleet_db()->prepare("UPDATE invitations SET okm = '' WHERE node_id = ? AND okm != ''")->execute(array($box['node_id']));
	}
	fleet_ops_follow($box, $status, $now);
	fleet_update_follow($box, $status, $now);
	if ($status !== null) {
		fleet_lock_follow($box, $status);
		fleet_users_follow($box, $status);
	}
	if ($state !== $box['state']) {
		fleet_stats_record($box['node_id'], $state, $now);
		fleet_audit('poll', 'state', "{$box['node_id']} ({$box['label']}): {$box['state']} -> {$state}" . (($error !== '') ? " ({$error})" : ''));
	}
	return $state;
}

/*
 * plugin_navbar: the Fleet item in the WebUI's top bar (System checks it
 * and shows it only to users who may open Fleet Activity). Quiet fleets
 * add nothing to the bar.
 */
function fleet_plugin_navbar($params) {
	if (!fleet_ctl_settings()['enable'] || !is_file(FLEET_DATA . '/fleet.db')) {
		return null;
	}
	try {
		return fleet_nav_now(time());
	} catch (Throwable $e) {
		return null;
	}
}
