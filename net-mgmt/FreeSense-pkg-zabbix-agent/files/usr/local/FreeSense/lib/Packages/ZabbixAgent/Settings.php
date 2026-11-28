<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return AgentPolicy::fromDocument($doc)->snapshot(InterfaceBinding::internalListenerAddresses($doc));
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new AgentService($this->store))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'listeners'=>[]];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status'=>$this->runtime()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$previous = AgentPolicy::fromDocument($doc);
		$choices = InterfaceBinding::internalListenerAddresses($doc);
		$revision = $fields['revision'] ?? null;
		if ($previous->snapshot($choices)['revision'] !== $revision) throw new DomainException('Zabbix settings or interface assignments changed. Reload before saving or applying.');
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new AgentService($this->store))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new InvalidArgumentException('Unknown Zabbix operation or extra fields.');
		$policy = $previous->draft($fields,$choices);
		$policy->write($doc);
		return $policy->snapshot($choices);
	}
}
