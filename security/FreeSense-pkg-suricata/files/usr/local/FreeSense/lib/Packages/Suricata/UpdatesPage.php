<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRefused;

/** Services > Suricata > Updates: the state of every rule source, the update log, and an update or forced update that runs in the background. */
final readonly class UpdatesPage implements PackagePage {
	private Store $suricata;

	/** @param ?Closure(bool):void $launch start the update in the background (a test supplies its own) */
	public function __construct(?Store $suricata = null, private ?Closure $launch = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		$c = $this->suricata->current();
		$service = $this->suricata->service;
		$updater = $service->updater();
		$status = $updater->status();
		$sources = [];
		foreach (Sources::enabled($c->data['config'], '8.0.0') as $source) {
			$state = $status[$source['id']] ?? null;
			$sources[] = ['id' => $source['id'], 'label' => $source['label'], 'updated' => $state['updated'] ?? 0, 'checked' => $state['checked'] ?? 0, 'ok' => $state['ok'] ?? null,
				'error' => $state['error'] ?? '', 'files' => $state['files'] ?? 0, 'md5' => substr($state['md5'] ?? '', 0, 12)];
		}
		return ['revision' => $c->revision(), 'sources' => $sources, 'lastUpdate' => $updater->lastRun(), 'interval' => $c->global('autoruleupdate'), 'time' => $c->global('autoruleupdatetime'),
			'running' => $service->updateRunning(), 'log' => $service->updateLog(100), 'categories' => count($updater->categories()), 'next' => $service->updateDue($c, time())];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'update') throw new \InvalidArgumentException('Unknown Suricata operation.');
		$c = $this->suricata->config($doc);
		if (Sources::enabled($c->data['config'], '8.0.0') === []) throw new PackageRefused('Turn on a rule source under Advanced first.');
		if ($this->suricata->service->updateRunning()) throw new PackageRefused('A rule update is already running.');
		($this->launch ?? self::launch(...))($fields['force']);
		return ['started' => true];
	}

	/** Start `freesense-suricata update` detached from the web request; it takes the update lock itself. */
	public static function launch(bool $force): void {
		$argv = ['/usr/sbin/daemon', '-f', '/usr/local/sbin/freesense-suricata', 'update', ...($force ? ['force'] : [])];
		if (!is_executable($argv[0])) throw new PackageRefused('The rule update could not be started.');
		$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, '/', ['PATH' => '/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin']);
		if ($process === false || proc_close($process) !== 0) throw new PackageRefused('The rule update could not be started.');
	}
}
