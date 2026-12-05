<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\{IdentityAwarePackagePage,PackageServiceStatus,RawGate};
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final class Settings implements IdentityAwarePackagePage, PackageServiceStatus {
	private readonly ConfigurationStore $store;
	private readonly RawGate $gate;
	/** The caller, once the registration handed it over; without it the caller holds no strong grant. */
	private ?ApiIdentity $identity = null;

	public function __construct(?ConfigurationStore $store = null, ?RawGate $gate = null) {
		$this->gate = $gate ?? Raw::gate();
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return ProxyPolicy::fromDocument($doc)->snapshot(InterfaceBinding::internalListenerAddresses($doc),ProxyMaterial::choices($doc));
	}

	public function forIdentity(ApiIdentity $identity): static {
		$page = clone $this;
		$page->identity = $identity;
		return $page;
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new ProxyService($this->store,gate:$this->gate))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'listeners'=>[]];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function values(): array {
		$doc = $this->store->document();
		$items = Raw::items(ProxyPolicy::fromDocument($doc)->settings);
		$advanced = $this->gate->status($items,$this->identity,Raw::FIELDS);
		$issues = $advanced['present'] && !$advanced['confirmed'] ? ['The advanced parameters are saved but not used until a holder of the Zabbix Proxy advanced privilege confirms them.'] : [];
		return self::snapshot($doc) + ['status'=>$this->runtime(),'advanced'=>$advanced,'issues'=>$issues];
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$previous = ProxyPolicy::fromDocument($doc);
		$choices = InterfaceBinding::internalListenerAddresses($doc);
		$revision = $fields['revision'] ?? null;
		if (Settings::snapshot($doc)['revision'] !== $revision) throw new DomainException('Zabbix Proxy settings or interface assignments changed. Reload before saving or applying.');
		unset($fields['revision']);
		if ($operation === 'confirmAdvanced' && !$fields) {
			$by = $this->gate->requireHolder($this->identity,'Confirming advanced parameters needs the Zabbix Proxy advanced privilege.');
			$this->gate->confirm(Raw::items($previous->settings),$by);
			return ['revision'=>$revision,'confirmed'=>true];
		}
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new ProxyService($this->store,gate:$this->gate))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new InvalidArgumentException('Unknown Zabbix Proxy operation or extra fields.');
		$before = Raw::items($previous->settings);
		$wasTrusted = $this->gate->trusted($before);
		if (!$this->gate->held($this->identity)) $fields = RawGate::carry($fields,$previous->settings,Raw::FIELDS);
		$psk = $fields['psk'] ?? null;
		unset($fields['psk']);
		$material = new ProxyMaterial($this->store);
		if ($psk !== null && !ProxyMaterial::validPsk($psk)) throw new InvalidField('psk','Enter 32 to 512 hexadecimal digits.');
		$reference = $psk !== null ? bin2hex(random_bytes(16)) : $previous->settings['pskRef'];
		$policy = $previous->draft($fields,$choices,ProxyMaterial::choices($doc),$reference);
		if ($psk !== null && $policy->settings['pskRef'] !== '') $material->installPsk($reference,$psk);
		$policy->write($doc);
		$this->gate->keep($before,Raw::items($policy->settings),$wasTrusted,$this->identity);
		return $policy->snapshot($choices,ProxyMaterial::choices($doc));
	}
}
