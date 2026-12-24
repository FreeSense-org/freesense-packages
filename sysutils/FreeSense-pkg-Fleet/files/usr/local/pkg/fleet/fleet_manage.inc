<?php
/*
 * fleet_manage.inc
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
 * Managing a firewall from the controller: reboot, its services and the
 * state table. Only for firewalls joined as Managed (a monitor-only box
 * refuses these calls itself). Halt is not offered: a halted box cannot be
 * started again remotely. Every action is audited on the controller and
 * logged on the box.
 */

require_once('fleet/fleet_store.inc');

/* pure: may the controller change this firewall? */
function fleet_manage_allowed(array $box): bool {
	return ($box['role'] ?? '') === 'managed';
}

/* pure: the services a box reported, sorted by description, with what each can do. */
function fleet_services_from(array $json): array {
	$out = array();
	foreach ((array)($json['data'] ?? array()) as $svc) {
		if (!is_array($svc) || !is_string($svc['name'] ?? null) || !preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $svc['name'])) {
			continue;
		}
		$entry = array('name' => $svc['name'], 'description' => html_entity_decode((string)($svc['description'] ?? ''), ENT_QUOTES),
		    'running' => !empty($svc['running']));
		foreach (array('mode', 'vpnid', 'zone') as $f) {
			if (isset($svc[$f])) {
				$entry[$f] = $svc[$f];
			}
		}
		$out[] = $entry;
	}
	usort($out, function ($a, $b) {
		return strcasecmp($a['description'] ?: $a['name'], $b['description'] ?: $b['name']);
	});
	return $out;
}

/* pure: the body that addresses one service (OpenVPN instances and captive portal zones need more than a name). */
function fleet_service_body(array $svc): array {
	$body = array('confirm' => true);
	if (isset($svc['mode'])) {
		$body['mode'] = (string)$svc['mode'];
	}
	if (isset($svc['vpnid'])) {
		$body['vpnid'] = (int)$svc['vpnid'];
	}
	if (isset($svc['zone'])) {
		$body['zone'] = (string)$svc['zone'];
	}
	return $body;
}

/* Who asks, as the box logs it: "admin@fleetctl". */
function fleet_operator(string $who): string {
	return substr($who . '@' . (function_exists('config_get_path') ? (string)config_get_path('system/hostname', 'controller') : 'controller'), 0, 80);
}

function fleet_manage_require(array $box): void {
	if (!fleet_manage_allowed($box)) {
		throw new RuntimeException('This firewall joined as Monitor only, so the controller may not change it. Let it leave and join again as Managed.');
	}
}

/* Reboot a firewall. Returns the words for the result. $task: the group operation's task for it, if any. */
function fleet_box_reboot(array $box, string $who, ?int $task = null): string {
	fleet_manage_require($box);
	/* The check, the claim of the task and the request are one step: a second click or a schedule waits for it and then sees it running. */
	$lock = fleet_node_lock($box['node_id']);
	try {
		if (fleet_op_running($box['node_id'], $task) !== null) {
			throw new RuntimeException('Something is already running on this firewall. Wait until it is done.');
		}
		if (($task !== null) && !fleet_op_claim($task)) {
			throw new FleetOpCancelled('It was cancelled before it started.');
		}
		/* One firewall of an HA pair alone: the same rule as a group reboot, so the pair never loses both at once. */
		if (($task === null) && (($ha = fleet_ha_wait($box['node_id'])) !== null)) {
			throw new RuntimeException($ha . '. Wait until the pair is healthy.');
		}
		list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/management/reboot', array('confirm' => true, 'operator' => fleet_operator($who)));
		if ($code !== 202) {
			throw new RuntimeException('The firewall refused the reboot: ' . fleet_box_error($code, $json));
		}
		fleet_audit($who, 'reboot', "{$box['node_id']} ({$box['label']}): reboot started");
		if ($task === null) {
			fleet_op_set(fleet_op_start($box['node_id'], 'reboot', 'Rebooting', $who), 'running', 'Rebooting', 10);
		} else {
			/* Started now: the poll compares the box's boot time with this. */
			fleet_db()->prepare("UPDATE ops SET state = 'running', text = 'Rebooting', started = ?, updated = ?, progress = 10 WHERE id = ?")->execute(array(time(), time(), $task));
		}
	} finally {
		fclose($lock);
	}
	return 'The firewall is rebooting. It is usually back within a few minutes; the dashboard shows when it is online again.';
}

/* Every table with rows about one firewall (its history in the audit log, Activity, alerts and backups stays). */
define('FLEET_BOX_TABLES', array('box_groups', 'compliance', 'policy_exceptions', 'bundle_state', 'remediation_state', 'users_sync', 'template_state', 'template_ignores',
    'state_log', 'samples', 'samples_hourly', 'gw_samples', 'gw_hourly', 'inet_state', 'inet_log', 'boxes'));

/* Delete everything the store knows about one firewall, its sealed API key included. Call it inside a transaction. */
function fleet_box_forget(string $node): void {
	foreach (FLEET_BOX_TABLES as $table) {
		fleet_db()->prepare("DELETE FROM {$table} WHERE node_id = ?")->execute(array($node));
	}
	fleet_db()->prepare("UPDATE invitations SET okm = '' WHERE node_id = ?")->execute(array($node));
	foreach (array('replica_status', 'verify_results', 'users_drift_ignored') as $name) {
		$all = json_decode((string)fleet_setting($name, '{}'), true) ?: array();
		if (isset($all[$node])) {
			unset($all[$node]);
			fleet_setting_set($name, json_encode($all, JSON_FORCE_OBJECT));
		}
	}
}

/*
 * Remove a firewall from the fleet, also one that is offline or gone for good. A managed firewall that answers
 * is told to leave first; then its tunnel peer and everything the controller knows about it go. Its backups
 * stay for the "keep backups of removed firewalls" time. Returns the words for the result; throws
 * RuntimeException while something runs on it.
 */
function fleet_box_remove(string $node, string $who): string {
	$lock = fleet_node_lock($node);
	try {
		$box = fleet_box_get($node);
		if ($box === null) {
			throw new RuntimeException('That firewall is not in the fleet any more.');
		}
		$busy = fleet_op_running($node);
		if ($busy !== null) {
			throw new RuntimeException('Something is running on this firewall (' . lcfirst((string)$busy['text']) . '). Wait until it is done, then remove it.');
		}
		$left = false;
		if (fleet_manage_allowed($box) && ($box['state'] === 'online')) {
			try {
				list($code) = fleet_box_call($box, 'POST', '/api/v1/management/leave', array('confirm' => true));
				$left = ($code === 200);
			} catch (RuntimeException $e) {
				/* It cannot be told: the controller forgets it all the same. */
			}
		}
		$groups = array();
		fleet_transaction(function () use ($node, &$groups): void {
			$q = fleet_db()->prepare("SELECT id, parent FROM ops WHERE node_id = ? AND state = 'queued'");
			$q->execute(array($node));
			foreach ($q->fetchAll() as $t) {
				fleet_op_set((int)$t['id'], 'skipped', 'Skipped: the firewall was removed from the fleet');
				$groups[(int)$t['parent']] = true;
			}
			fleet_box_forget($node);
		});
		foreach (array_keys(array_filter($groups, function ($id) { return $id > 0; }, ARRAY_FILTER_USE_KEY)) as $id) {
			fleet_op_group_update($id);
		}
	} finally {
		fclose($lock);
	}
	fleet_ctl_peer_remove($box);
	fleet_audit($who, 'removed', "{$node} ({$box['label']}): " . ($left ? 'told to leave the fleet' : 'not told (it was offline, monitor only or did not answer)'), $node);
	return sprintf('%s was removed from the fleet.', $box['label']) . ($left ? '' : ' It could not be told: on the firewall itself, choose System > Central Management > Leave the fleet.');
}

/* The firewall's services, as it reports them now. */
function fleet_box_services(array $box): array {
	list($code, $json) = fleet_box_call($box, 'GET', '/api/v1/status/services');
	if ($code !== 200) {
		throw new RuntimeException('The firewall did not list its services: ' . fleet_box_error($code, $json));
	}
	return fleet_services_from($json);
}

/* Start, stop or restart one service. Returns the words for the result. */
function fleet_box_service(array $box, array $svc, string $action, string $who): string {
	fleet_manage_require($box);
	if (!in_array($action, array('start', 'stop', 'restart'), true)) {
		throw new RuntimeException('Unknown action.');
	}
	list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/services/' . rawurlencode($svc['name']) . '/' . $action, fleet_service_body($svc));
	if ($code !== 200) {
		throw new RuntimeException(fleet_box_error($code, $json));
	}
	$label = ($svc['description'] ?? '') ?: $svc['name'];
	fleet_audit($who, 'service', "{$box['node_id']} ({$box['label']}): {$action} {$label}");
	$done = array('start' => 'started', 'stop' => 'stopped', 'restart' => 'restarted');
	return ucfirst("{$label} {$done[$action]}.");
}

/* Reset the state table (every connection through the firewall is dropped). */
function fleet_box_states_reset(array $box, string $who): string {
	fleet_manage_require($box);
	list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/diagnostics/states/reset', array('confirm' => true));
	if (($code !== 200) && ($code !== 202)) {
		throw new RuntimeException('The firewall refused: ' . fleet_box_error($code, $json));
	}
	fleet_audit($who, 'states_reset', "{$box['node_id']} ({$box['label']}): state table reset");
	return 'The state table is being reset. Connections through the firewall start again.';
}
