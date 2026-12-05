<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DomainException;
use FreeSense\Notifications\{Channel,Severity};
use FreeSense\Validation\InvalidField;

/**
 * Forward selected Fleet events through the System notification channels with bounded retry. Each channel subscribes to the
 * events it wants; the System Notifications page still owns the channel settings and secrets.
 */
final readonly class ControllerAlerts {
	private const int LIMIT = 64;
	private const int LIFETIME = 3600;
	private const int REPORT_INTERVAL = 86400;
	private const array RANK = ['info' => 1, 'warning' => 2, 'critical' => 3];

	/** event => [label, severity]. The order is the order of the page. */
	public const array EVENTS = [
		'offline' => ['Firewall offline', 'critical'],
		'online' => ['Firewall back online', 'info'],
		'op_failed' => ['An operation failed', 'warning'],
		'backup_failed' => ['A backup failed', 'warning'],
		'schedule_failed' => ['A scheduled job did not complete', 'warning'],
		'policy' => ['A policy check failed', 'warning'],
		'copies' => ['Controller copies failed', 'warning'],
		'ha' => ['An HA pair needs attention', 'warning'],
		'enrollment' => ['An enrollment was rejected', 'warning'],
		'report' => ['Daily report', 'info'],
	];

	public function __construct(private ControllerVault $vault) {}

	/** The event an activity entry means, or null when it needs no alert. */
	public static function classify(string $action, bool $attention): ?string {
		if ($action === 'Connection recovered') return 'online';
		if ($action === 'Enrollment rejected') return 'enrollment';
		if (!$attention) return null;
		return match (true) {
			$action === 'Connection lost' => 'offline',
			$action === 'Backup collection' => 'backup_failed',
			$action === 'Schedule run' => 'schedule_failed',
			str_starts_with($action, 'Policy') => 'policy',
			str_starts_with($action, 'Controller copies') => 'copies',
			str_starts_with($action, 'HA pair') => 'ha',
			default => 'op_failed',
		};
	}

	/** @return array<string,list<string>> channel value => subscribed events; every event on every channel until saved */
	public static function subscriptions(array $db): array {
		$all = array_keys(self::EVENTS);
		$stored = $db['alertSubs'] ?? null;
		$subs = [];
		foreach (Channel::cases() as $channel) $subs[$channel->value] = is_array($stored) ? array_values($stored[$channel->value] ?? []) : $all;
		return $subs;
	}

	public static function settings(array $db): array {
		$subs = self::subscriptions($db);
		$events = [];
		foreach (self::EVENTS as $id => [$label, $severity]) $events[] = ['id' => $id, 'label' => $label, 'severity' => $severity];
		return ['notify' => $db['alertsEnabled'] ?? false, 'alertRevision' => hash('sha256', $db['alertGeneration'] ?? ''),
			'alertMinSeverity' => $db['alertMin'] ?? 'info', 'alertReport' => $db['alertReport'] ?? false,
			'alertEvents' => $events, 'alertSubscriptions' => $subs,
			'alertChannels' => array_map(static fn(Channel $c): array => ['value' => $c->value, 'label' => $c->label()], Channel::cases())];
	}

	/**
	 * @param ?array<string,list<string>> $subscriptions channel value => events; null keeps the saved choice
	 */
	public function configure(string $revision, bool $enabled, ?array $subscriptions = null, ?string $minSeverity = null, ?bool $report = null): void {
		$this->vault->transaction(static function (array &$db) use ($revision, $enabled, $subscriptions, $minSeverity, $report): void {
			if (!hash_equals(self::settings($db)['alertRevision'], $revision)) {
				throw new DomainException('Fleet notification settings changed. Refresh first.');
			}
			if ($minSeverity !== null) {
				if (!isset(self::RANK[$minSeverity])) throw new InvalidField('minSeverity', 'Choose Info, Warning or Critical.');
				$db['alertMin'] = $minSeverity;
			}
			if ($subscriptions !== null) {
				$clean = [];
				foreach (Channel::cases() as $channel) {
					$chosen = $subscriptions[$channel->value] ?? [];
					if (!is_array($chosen) || !array_is_list($chosen) || array_diff($chosen, array_keys(self::EVENTS))) throw new InvalidField($channel->value.'Events', 'Choose known Fleet events.');
					$clean[$channel->value] = array_values(array_intersect(array_keys(self::EVENTS), $chosen));
				}
				$db['alertSubs'] = $clean;
			}
			if ($report !== null) $db['alertReport'] = $report;
			if ($enabled && !($db['alertsEnabled'] ?? false)) $db['alertReportAt'] = time();
			$db['alertsEnabled'] = $enabled;
			$db['alertGeneration'] = bin2hex(random_bytes(16));
			if (!$enabled) unset($db['alertQueue']);
		});
	}

	public static function enqueue(array &$db, string $action, bool $attention, int $now): void {
		if (!($db['alertsEnabled'] ?? false)) return;
		$event = self::classify($action, $attention);
		if ($event === null) return;
		[, $severity] = self::EVENTS[$event];
		if (self::RANK[$severity] < self::RANK[$db['alertMin'] ?? 'info']) return;
		$channels = [];
		foreach (self::subscriptions($db) as $channel => $events) if (in_array($event, $events, true)) $channels[] = $channel;
		if ($channels === []) return;
		// Names, addresses and configuration values stay on the grant-protected Activity page.
		$db['alertQueue'][bin2hex(random_bytes(16))] = ['action' => $action, 'event' => $event, 'severity' => $severity, 'channels' => $channels,
			'attention' => $attention, 'time' => $now];
		if (count($db['alertQueue']) > self::LIMIT) array_shift($db['alertQueue']);
	}

	/** Counts only: no names or addresses leave the controller. */
	private static function report(array $db, int $now): string {
		$total = $problems = 0;
		$by = [];
		foreach ($db['activity'] ?? [] as $entry) {
			if ($entry['time'] < $now - self::REPORT_INTERVAL) continue;
			$total++;
			$event = self::classify($entry['action'], in_array($entry['result'], ['Suspended', 'Window closed', 'Missed', 'Interrupted', 'Target changed', 'No managed targets', 'Stopped',
				'Ownership conflict', 'Release required', 'Preview unavailable', 'Delivery unconfirmed', 'Refused', 'Unavailable', 'Too large', 'Archive full', 'Quota full'], true));
			if ($event !== null && $event !== 'online') {
				$problems++;
				$by[$event] = ($by[$event] ?? 0) + 1;
			}
		}
		$online = 0;
		foreach ($db['nodes'] ?? [] as $node) if (isset($node['lastPoll']) && ($node['lastSeen'] ?? null) === $node['lastPoll']) $online++;
		$lines = ["Firewalls: " . count($db['nodes'] ?? []) . ", answering now: $online.", "Events in the last 24 hours: $total, needing attention: $problems."];
		foreach ($by as $event => $count) $lines[] = self::EVENTS[$event][0] . ": $count";
		return implode("\n", $lines);
	}

	/** System owns channel retries after accepting a notice into its inbox and queue. */
	public function deliver(int $now, Closure $send): bool {
		$claim = $this->vault->transaction(static function (array &$db) use ($now): ?array {
			if (!($db['alertsEnabled'] ?? false)) return null;
			if (($db['alertReport'] ?? false) && ($db['alertReportAt'] ?? 0) + self::REPORT_INTERVAL <= $now) {
				$db['alertReportAt'] = $now;
				$channels = [];
				foreach (self::subscriptions($db) as $channel => $events) if (in_array('report', $events, true)) $channels[] = $channel;
				if ($channels !== []) {
					$db['alertQueue'][bin2hex(random_bytes(16))] = ['action' => 'Daily report', 'event' => 'report', 'severity' => 'info', 'channels' => $channels,
						'attention' => false, 'time' => $now, 'body' => self::report($db, $now)];
				}
			}
			foreach ($db['alertQueue'] ?? [] as $id => $alert) {
				if ($alert['time'] + self::LIFETIME <= $now) {
					unset($db['alertQueue'][$id]);
					continue;
				}
				if (($alert['retry'] ?? 0) > $now) continue;
				$db['alertQueue'][$id]['retry'] = $now + 60;
				return [$id, $alert];
			}
			return null;
		});
		if ($claim === null) return false;
		[$id, $alert] = $claim;
		$severity = match ($alert['severity'] ?? ($alert['attention'] ? 'warning' : 'info')) { 'critical' => Severity::Critical, 'warning' => Severity::Warning, default => Severity::Info };
		$send($severity, 'Fleet: ' . $alert['action'], $alert['body'] ?? 'Open Fleet activity on the controller for the affected firewall and result.',
			'fleet', '/status/fleet/activity', false, $alert['channels'] ?? null);
		$this->vault->transaction(static function (array &$db) use ($id): void {
			unset($db['alertQueue'][$id]);
		});
		return true;
	}
}
