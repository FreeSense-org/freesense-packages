<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;

/** Where copies of the controller live, how recent they are and the one-time recovery key. */
final readonly class RecoveryPage implements PackageQueryPage {
	private ControllerVault $vault;

	public function __construct() {
		$this->vault = new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$latest = null;
		try { $latest = (new ControllerSelfBackup($this->vault))->latest(); } catch (\RuntimeException) { /* an unreadable backup is shown as missing */ }
		return $this->vault->inspect(static function (array $db) use ($latest): array {
			$peers = [];
			foreach (ControllerRecovery::peers($db) as $node) {
				$status = $db['replicaStatus'][$node] ?? null;
				$peers[] = ['node' => $node, 'label' => $db['nodes'][$node]['label'], 'time' => $status['time'] ?? null, 'result' => $status['result'] ?? null,
					'used' => $status['used'] ?? null, 'quota' => $status['quota'] ?? null];
			}
			return ControllerRecovery::settings($db) + ['targets' => BackupSets::targets($db), 'peers' => $peers, 'fresh' => $db['nodes'] === [] && !($db['recoveryCreated'] ?? null), 'selfBackup' => $latest === null ? null : $latest['created']];
		});
	}

	public function queryValues(array $query): array {
		$view = $this->values();
		$text = $query['q'] ?? '';
		if ($text !== '') $view['peers'] = array_values(array_filter($view['peers'], static fn(array $row): bool => stripos($row['label'], $text) !== false));
		return $view;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$recovery = new ControllerRecovery($this->vault);
		if ($operation === 'targets') {
			$recovery->configure($fields['revision'], $fields['targets'] ?? []);
			return ['saved' => true];
		}
		if ($operation === 'recover') {
			try { $result = $recovery->recoverUpload($fields['archive'], $fields['key']); }
			catch (\InvalidArgumentException|\DomainException $error) { throw new \FreeSense\Http\Packages\PackageRefused($error->getMessage()); }
			return ['recovered' => true] + $result;
		}
		return ['key' => $recovery->createKey($fields['revision'], time())];
	}
}
