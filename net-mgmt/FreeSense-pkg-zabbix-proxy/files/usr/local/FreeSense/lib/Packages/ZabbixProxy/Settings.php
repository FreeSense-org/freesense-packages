<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return ProxyPolicy::fromDocument($doc)->snapshot(InterfaceBinding::internalListenerAddresses($doc),ProxyMaterial::choices($doc));
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new ProxyService($this->store))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'listeners'=>[]];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status'=>$this->runtime()];
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$previous = ProxyPolicy::fromDocument($doc);
		$choices = InterfaceBinding::internalListenerAddresses($doc);
		$revision = $fields['revision'] ?? null;
		if (Settings::snapshot($doc)['revision'] !== $revision) throw new DomainException('Zabbix Proxy settings or interface assignments changed. Reload before saving or applying.');
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new ProxyService($this->store))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new InvalidArgumentException('Unknown Zabbix Proxy operation or extra fields.');
		$psk = $fields['psk'] ?? null;
		unset($fields['psk']);
		$material = new ProxyMaterial($this->store);
		if ($psk !== null && !ProxyMaterial::validPsk($psk)) throw new InvalidField('psk','Enter 32 to 512 hexadecimal digits.');
		$reference = $psk !== null ? bin2hex(random_bytes(16)) : $previous->settings['pskRef'];
		$policy = $previous->draft($fields,$choices,ProxyMaterial::choices($doc),$reference);
		if ($psk !== null && $policy->settings['pskRef'] !== '') $material->installPsk($reference,$psk);
		$policy->write($doc);
		return $policy->snapshot($choices,ProxyMaterial::choices($doc));
	}
}
