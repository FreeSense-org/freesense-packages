<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\{CommandOutput,SupervisedDaemon};
use RuntimeException;

/** Turn the saved configuration into a running filter: configuration file, process, list downloads and protection pause. */
final readonly class ShieldService {
	public function __construct(private ?ShieldRuntime $runtime = null) {}

	private static function native(): bool {
		return PHP_OS === 'FreeBSD';
	}

	private function runtime(): ShieldRuntime {
		return $this->runtime ?? new ShieldRuntime();
	}

	/** @return list<string> the assigned interface roles a listener may use. */
	public static function roles(DOMDocument $doc): array {
		return array_keys(InterfaceBinding::selectableBindings($doc));
	}

	/** The listen port of the DNS Resolver while it runs, else null. */
	public static function resolverPort(DOMDocument $doc): ?int {
		$unbound = XmlFields::child($doc->documentElement, 'unbound');
		if ($unbound === null || XmlFields::child($unbound, 'enable') === null) return null;
		$port = XmlFields::optionalText($unbound, 'port') ?? '';
		return preg_match('/\A[1-9][0-9]{0,4}\z/', $port) === 1 && (int)$port <= 65535 ? (int)$port : 53;
	}

	/** Addresses of the assigned interfaces by role. */
	private static function addresses(DOMDocument $doc): array {
		$byRole = [];
		foreach (InterfaceBinding::configuredListenerAddresses($doc, false) as $row) $byRole[$row['role']][] = $row['address'];
		return $byRole;
	}

	/** The configuration file for AdGuard Home. Reads the document only. */
	public static function yamlFor(ShieldConfig $config, DOMDocument $doc, int $pausedUntil = 0): string {
		$domain = 'localdomain';
		$system = XmlFields::child($doc->documentElement, 'system');
		if ($system !== null && ($text = XmlFields::optionalText($system, 'domain')) !== null && ShieldText::domain($text) !== null) $domain = $text;
		$data = $config->data;
		return (new AdGuardYaml($data, ShieldRuntime::FILTERS, AdGuardYaml::bindHosts($data, self::addresses($doc)), $domain,
			self::resolverPort($doc) ?? 5335, $pausedUntil))->render();
	}

	/** Install the configuration and (re)start, or stop when Threat Shield is off. Call with the configuration lock held. */
	public function apply(ShieldConfig $config, DOMDocument $doc): array {
		if (!self::native()) return ['state' => 'unavailable', 'running' => false];
		$runtime = $this->runtime();
		if (!$config->get('enable')) {
			$runtime->stop();
			return $this->status($config);
		}
		$updater = $this->updater();
		$updater->prune($config->records('feeds'));
		$updater->placeholders($config->records('feeds'));
		try {
			$runtime->writeConfig(self::yamlFor($config, $doc, $runtime->pausedUntil()));
			$runtime->restart($config->get('http_port'));
		} catch (RuntimeException $failure) {
			throw new PackageRefused($failure->getMessage());
		}
		return $this->status($config);
	}

	public function updater(): FeedUpdater {
		return new FeedUpdater(ShieldRuntime::FILTERS, ShieldRuntime::FEED_STATUS);
	}

	public function api(ShieldConfig $config): ShieldApi {
		return new ShieldApi($config->get('http_port'));
	}

	/** @return array{state:string,running:bool,pausedUntil:int} */
	public function status(ShieldConfig $config): array {
		if (!self::native()) return ['state' => 'unavailable', 'running' => false, 'pausedUntil' => 0];
		try {
			$running = $this->runtime()->pid() !== null;
			$paused = $this->runtime()->pausedUntil();
		} catch (RuntimeException) {
			return ['state' => 'unavailable', 'running' => false, 'pausedUntil' => 0];
		}
		$state = match (true) {
			$running && $paused !== 0 => 'paused',
			$running => 'running',
			$config->get('enable') => 'stopped',
			default => 'disabled',
		};
		return ['state' => $state, 'running' => $running, 'pausedUntil' => $paused];
	}

	/** Pause filtering for some seconds, or until resumed (0). */
	public function pause(ShieldConfig $config, int $seconds): array {
		$runtime = $this->runtime();
		if (!$config->get('enable') || !self::native() || !$runtime->pid()) throw new PackageRefused('Threat Shield is not running.');
		$until = $seconds > 0 ? time() + $seconds : -1;
		$runtime->setPause($until);
		try {
			$this->api($config)->protection(false, $seconds > 0 ? $seconds * 1000 : 0);
		} catch (RuntimeException $failure) {
			$runtime->setPause(0);
			throw new PackageRefused($failure->getMessage());
		}
		return $this->status($config);
	}

	public function resume(ShieldConfig $config): array {
		$runtime = $this->runtime();
		$runtime->setPause(0);
		if (self::native() && $runtime->pid() !== null) {
			try {
				$this->api($config)->protection(true);
			} catch (RuntimeException $failure) {
				throw new PackageRefused($failure->getMessage());
			}
		}
		return $this->status($config);
	}

	/** Start the list download in the background: it can take minutes and must not hold the configuration lock. */
	public function startUpdate(): void {
		if (!self::native()) throw new PackageRefused('Updating lists needs a running appliance.');
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/usr/bin/lockf', '-t', '0', ShieldRuntime::STATE . '.update.lock',
			'/usr/local/sbin/freesense-threatshield', 'update']), 512, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		if ($result->exitCode !== 0) throw new PackageRefused('The list update could not be started.');
	}

	/** Download the lists and make AdGuard Home read them. Returns the per-list status. */
	public function updateLists(ShieldConfig $config): array {
		if (!self::native()) throw new PackageRefused('Updating lists needs a running appliance.');
		$updater = $this->updater();
		$status = $updater->update($config->records('feeds'));
		if ($this->runtime()->pid() !== null) {
			try {
				$this->api($config)->refreshFilters();
			} catch (RuntimeException) {
				// The lists are on disk; AdGuard Home reads them at its next refresh.
			}
		}
		return $status;
	}

	/** Seconds until the lists are due again; 0 or less means now. */
	public function dueIn(ShieldConfig $config): int {
		$status = $this->updater()->status();
		foreach ($config->records('feeds') as $feed) {
			if ($feed['enabled'] && !($status[$feed['id']]['ok'] ?? false)) return 0;
		}
		$last = $this->updater()->lastUpdate();
		return $last + FeedCatalog::INTERVALS[$config->get('feed_update_interval')] * 3600 - time();
	}
}
