<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\PackageServiceStatus;
use RuntimeException;

/** Services > Suricata: the state of every interface instance with start, stop and restart, the rule sources and the blocking switch. */
final readonly class OverviewPage implements PackageServiceStatus {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function serviceState(): string {
		$doc = $this->suricata->store->document();
		$rows = $this->suricata->service->status($this->suricata->config($doc), $doc);
		$enabled = array_filter($rows, static fn(array $r): bool => $r['enable']);
		if ($enabled === []) return 'disabled';
		$running = array_filter($enabled, static fn(array $r): bool => $r['running']);
		return count($running) === count($enabled) ? 'running' : (count($running) === 0 ? 'stopped' : 'degraded');
	}

	/** Whether the operator enabled the package's firewall blocks (the pf hook of planning/package-pf-hook.md). */
	public static function hookEnabled(DOMDocument $doc): bool {
		return PackageHookSettings::fromDocument($doc)->packages['suricata']['enable'] ?? false;
	}

	public static function hookPrefix(): string {
		return getenv('FREESENSE_PACKAGE_PREFIX') ?: PackageHook::PREFIX;
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$service = $this->suricata->service;
		$engine = '';
		if (Service::native()) {
			try {
				$engine = (new Runtime($service->paths()))->version();
			} catch (RuntimeException) {
				$engine = '';
			}
		}
		$updater = $service->updater();
		$status = $updater->status();
		$g = $c->data['config'];
		$sources = [];
		foreach (Sources::enabled($g, $engine ?: '8.0.0') as $source) {
			$state = $status[$source['id']] ?? null;
			$sources[] = ['id' => $source['id'], 'label' => $source['label'], 'updated' => $state['updated'] ?? 0, 'ok' => $state['ok'] ?? null, 'error' => $state['error'] ?? '',
				'files' => $state['files'] ?? 0];
		}
		$journal = (new Blocker($service->paths(), new PfTable()))->journal();
		return ['revision' => $c->revision(), 'configured' => $c->configured, 'engine' => $engine, 'native' => Service::native(), 'interfaces' => $service->status($c, $doc),
			'sources' => $sources, 'lastUpdate' => $updater->lastRun(), 'autoruleupdate' => $g['autoruleupdate'], 'categories' => count($updater->categories()),
			'blocked' => count($journal), 'hook' => self::hookEnabled($doc), 'blocking' => count($c->blocking()),
			'lists' => ['pass' => count($c->records('passlist')), 'suppress' => count($c->records('suppress')), 'sid' => count($c->records('sidlist'))],
			'roleLabels' => Service::labels($doc), 'state' => $this->serviceState()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$c = $this->suricata->config($doc);
		$service = $this->suricata->service;
		if ($operation === 'control') {
			$row = $c->interface($fields['uuid']) ?? throw new PackageRefused('This Suricata interface no longer exists.');
			if ($fields['action'] === 'stop') {
				$service->stop($c, $doc, $row['uuid']);
				return ['done' => true];
			}
			if (!$row['enable']) throw new PackageRefused('Turn the interface on in its settings first.');
			$service->apply($c, $doc, false, [$row['uuid']]);
			return ['done' => true];
		}
		if ($operation === 'controlAll') {
			if ($fields['action'] === 'stop') {
				foreach ($c->interfaces() as $row) $service->stop($c, $doc, $row['uuid']);
			} else {
				$service->apply($c, $doc);
			}
			return ['done' => true];
		}
		throw new \InvalidArgumentException('Unknown Suricata operation.');
	}
}
