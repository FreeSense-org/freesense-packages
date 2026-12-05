<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Validation\TextFormat;

/** Store only reviewed action/result names and public inventory labels, newest 256 events per controller. */
final class ActivityLog {
	private const int LIMIT = 256;
	private const array ACTIONS = ['HA pair created', 'HA pair removed', 'Policy saved', 'Policy deleted', 'Policy exception saved', 'Policy exception ended',
		'Schedule run', 'Connection lost', 'Connection recovered', 'Group created', 'Group changed', 'Group deleted', 'DNS template created', 'DNS template changed', 'DNS template deleted',
		'DNS preview', 'DNS apply', 'Time template created', 'Time template changed', 'Time template deleted', 'Time preview', 'Time apply', 'SNMP template created', 'SNMP template changed', 'SNMP template deleted', 'SNMP preview', 'SNMP apply', 'Remote logging template created', 'Remote logging template changed', 'Remote logging template deleted', 'Remote logging preview', 'Remote logging apply', 'Invitation withdrawn', 'Monitor approved', 'Managed access approved', 'Enrollment rejected', 'Firewall removed', 'Connection saved', 'Backup collection', 'Controller changes suspended', 'Controller changes resumed', 'Factory batch issued', 'User preview', 'User apply', 'Account comparison started', 'Account comparison cleared', 'Controller copies saved', 'Controller copies synced', 'Recovery key created'];
	private const array RESULTS = ['Suspended', 'Window closed', 'Completed', 'Missed', 'Interrupted', 'Target changed', 'No managed targets', 'Stopped', 'Done', 'Collected', 'Unchanged', 'Different', 'Unclaimed', 'In sync', 'Ownership conflict', 'Release required', 'Released', 'Applied',
		'Preview unavailable', 'Delivery unconfirmed', 'Refused', 'Unavailable', 'Too large', 'Archive full', 'Synced', 'Quota full'];
	private const array ATTENTION = ['Suspended', 'Window closed', 'Missed', 'Interrupted', 'Target changed', 'No managed targets', 'Stopped', 'Ownership conflict', 'Release required', 'Preview unavailable', 'Delivery unconfirmed', 'Refused', 'Unavailable', 'Too large', 'Archive full', 'Quota full'];

	/** Called inside the same controller transaction as the completed action. Values are never assembled from native errors or wire bodies. */
	public static function record(array &$db, string $action, string $subject, string $result = 'Done', ?string $template = null, ?string $node = null): void {
		if (!in_array($action, self::ACTIONS, true) || !in_array($result, self::RESULTS, true)) throw new \LogicException('Unregistered Fleet activity.');
		foreach ([$subject, $template] as $label) {
			if ($label !== null && (strlen($label) > 160 || !TextFormat::PrintableLine->accepts($label))) throw new \LogicException('Invalid Fleet inventory label.');
		}
		if ($node !== null && (!isset($db['nodes'][$node]) || strlen($node) > 64 || !TextFormat::ServiceIdentifier->accepts($node))) {
			throw new \LogicException('Unregistered Fleet activity target.');
		}
		$now = time();
		if ($db['alertsEnabled'] ?? false) ControllerAlerts::enqueue($db, $action, in_array($result, self::ATTENTION, true), $now);
		$db['activity'][] = ['time' => $now, 'action' => $action, 'subject' => $subject, 'template' => $template, 'result' => $result, 'node' => $node];
		if (count($db['activity']) > self::LIMIT) $db['activity'] = array_slice($db['activity'], -self::LIMIT);
	}

	public static function listing(array $db, array $query): array {
		$events = [];
		$q = $query['q'] ?? '';
		foreach (array_reverse($db['activity'] ?? []) as $event) {
			if (isset($query['node']) && ($event['node'] ?? null) !== $query['node']) continue;
			$attention = in_array($event['result'], self::ATTENTION, true);
			if (($query['state'] ?? 'all') === 'attention' && !$attention) continue;
			$row = ['time' => $event['time'], 'action' => $event['action'], 'subject' => $event['subject'], 'template' => $event['template'],
				'result' => $event['result'], 'attention' => $attention, 'node' => $event['node'] ?? null];
			if ($q === '' || stripos(implode(' ', [$row['subject'], $row['template'], $row['action'], $row['result']]), $q) !== false) $events[] = $row;
		}
		return $events;
	}
}
