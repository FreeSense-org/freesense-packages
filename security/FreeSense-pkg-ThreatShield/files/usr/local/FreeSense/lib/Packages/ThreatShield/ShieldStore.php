<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;

/** Shared by every Threat Shield page: read the saved configuration, change it under its revision and apply it. */
final readonly class ShieldStore {
	public ConfigurationStore $store;
	public ShieldService $service;

	public function __construct(?ConfigurationStore $store = null, ?ShieldService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->service = $service ?? new ShieldService();
	}

	public function config(DOMDocument $doc): ShieldConfig {
		return ShieldConfig::fromDocument($doc);
	}

	public function current(): ShieldConfig {
		return $this->config($this->store->document());
	}

	/**
	 * Replace some keys when the page's revision is still the saved one. The whole configuration is validated and applied to the running filter
	 * before it is written, so a configuration AdGuard Home rejects is not saved.
	 * @param callable(ShieldConfig):array $change the keys to replace
	 */
	public function commit(DOMDocument $doc, string $revision, callable $change): ShieldConfig {
		$before = $this->config($doc);
		if (!hash_equals($before->revision(), $revision)) {
			throw new DomainException('The Threat Shield configuration changed. Refresh before saving.');
		}
		$after = $before->with($change($before), ShieldService::roles($doc), ShieldService::resolverPort($doc));
		if ($after->data !== $before->data || !$before->configured) {
			$this->service->apply($after, $doc);
			$after->write($doc);
		}
		return $after;
	}
}
