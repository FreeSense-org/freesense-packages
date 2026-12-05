<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{IdentityAwarePackagePage,PackageServiceStatus,RawGate};
use FreeSense\System\LocalAdministrator;

final readonly class Settings implements IdentityAwarePackagePage, PackageServiceStatus {
	private ConfigurationStore $store;
	private RawGate $gate;

	/** The caller, once the registration handed it over; without it the caller holds no strong grant. */
	public function __construct(?ConfigurationStore $store = null, ?RawGate $gate = null, private ?ApiIdentity $identity = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->gate = $gate ?? Raw::gate();
	}

	public function forIdentity(ApiIdentity $identity): static { return new static($this->store,$this->gate,$identity); }

	public static function snapshot(DOMDocument $doc): array {
		return SyslogPolicy::fromDocument($doc)->snapshot(SyslogPolicy::choices($doc),SyslogPolicy::pki($doc));
	}

	private function status(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new SyslogService($this->store,gate:$this->gate))->status(); }
			catch (\RuntimeException|\InvalidArgumentException|\JsonException) {}
		}
		return ['state'=>'unavailable','running'=>false,'revision'=>null,'listeners'=>[]];
	}

	public function values(): array {
		$doc = $this->store->document();
		$policy = SyslogPolicy::fromDocument($doc);
		$items = Raw::items($policy->settings['objects']);
		return self::snapshot($doc) + ['status'=>$this->status(),'advanced'=>$this->gate->status($items,$this->identity,Raw::FIELDS),
			'issues'=>SyslogConfiguration::issues($policy->withObjectsConfirmed($this->gate->trusted($items)))];
	}
	public function serviceState(): string { return $this->status()['state']; }

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (!is_string($fields['revision'] ?? null)) throw new \InvalidArgumentException('Expected a Syslog-ng edit revision.');
		$revision = $fields['revision'];
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new SyslogService($this->store,gate:$this->gate))->apply($doc,$revision);
		}
		$policy = SyslogPolicy::fromDocument($doc);
		if ($operation === 'confirmAdvanced' && !$fields) {
			$by = $this->gate->requireHolder($this->identity,'Confirming custom objects needs the Syslog-ng advanced privilege.');
			if (!hash_equals($policy->snapshot(SyslogPolicy::choices($doc))['revision'],$revision)) throw new \DomainException('Syslog-ng settings or interfaces changed. Reload before confirming.');
			$this->gate->confirm(Raw::items($policy->settings['objects']),$by);
			return ['revision'=>$revision,'confirmed'=>true];
		}
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Syslog-ng settings operation.');
		$before = Raw::items($policy->settings['objects']);
		$wasTrusted = $this->gate->trusted($before);
		if (!$this->gate->held($this->identity)) $fields = RawGate::carry($fields,$policy->settings,Raw::FIELDS);
		$saved = $policy->replace($doc,$revision,$fields);
		$this->gate->keep($before,Raw::items($saved['objects']),$wasTrusted,$this->identity);
		return $saved;
	}
}
