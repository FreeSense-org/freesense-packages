<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;

final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private SnapshotCollector $collector = new SnapshotCollector(),
		private ?LldpService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$draft = LldpPolicy::draft($this->store->document());
		try {
			$runtime = ($this->service ?? new LldpService($this->store))->status();
		} catch (RuntimeException) {
			$runtime = ['running'=>false,'revision'=>null,'state'=>'unavailable'];
		}
		return $draft + ['runtime'=>$runtime];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		if ($operation === 'apply') return ($this->service ?? new LldpService($this->store))->apply($doc,$revision);
		if ($operation !== 'save') throw new FormError(404,'unknown_operation','Unknown LLDP settings operation.');
		unset($fields['revision']);
		$snapshot = $fields['enable'] ? $this->collector->collect() : null;
		return LldpPolicy::save($doc,$revision,$fields,$snapshot);
	}
}
