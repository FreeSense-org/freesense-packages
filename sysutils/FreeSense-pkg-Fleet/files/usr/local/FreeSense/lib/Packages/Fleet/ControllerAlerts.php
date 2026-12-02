<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DomainException;
use FreeSense\Notifications\Severity;

/** Forward selected Fleet events through System notification settings with bounded retry. */
final readonly class ControllerAlerts {
	private const int LIMIT = 64;
	private const int LIFETIME = 3600;

	public function __construct(private ControllerVault $vault) {}

	public static function settings(array $db): array {
		return ['notify'=>$db['alertsEnabled'] ?? false, 'alertRevision'=>hash('sha256', $db['alertGeneration'] ?? '')];
	}

	public function configure(string $revision, bool $enabled): void {
		$this->vault->transaction(static function (array &$db) use ($revision, $enabled): void {
			if (!hash_equals(self::settings($db)['alertRevision'], $revision)) {
				throw new DomainException('Fleet notification settings changed. Refresh first.');
			}
			$db['alertsEnabled'] = $enabled;
			$db['alertGeneration'] = bin2hex(random_bytes(16));
			if (!$enabled) unset($db['alertQueue']);
		});
	}

	public static function enqueue(array &$db, string $action, bool $attention, int $now): void {
		if (!($db['alertsEnabled'] ?? false) || (!$attention && $action !== 'Connection recovered')) return;
		// Names, addresses and configuration values stay on the grant-protected Activity page.
		$db['alertQueue'][bin2hex(random_bytes(16))] = ['action'=>$action, 'attention'=>$attention, 'time'=>$now];
		if (count($db['alertQueue']) > self::LIMIT) array_shift($db['alertQueue']);
	}

	/** System owns channel retries after accepting a notice into its inbox and queue. */
	public function deliver(int $now, Closure $send): bool {
		$claim = $this->vault->transaction(static function (array &$db) use ($now): ?array {
			if (!($db['alertsEnabled'] ?? false)) return null;
			foreach ($db['alertQueue'] ?? [] as $id=>$alert) {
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
		$send($alert['attention'] ? Severity::Warning : Severity::Info, 'Fleet: ' . $alert['action'],
			'Open Fleet activity on the controller for the affected firewall and result.', 'fleet', '/status/fleet/activity');
		$this->vault->transaction(static function (array &$db) use ($id): void {
			unset($db['alertQueue'][$id]);
		});
		return true;
	}
}
