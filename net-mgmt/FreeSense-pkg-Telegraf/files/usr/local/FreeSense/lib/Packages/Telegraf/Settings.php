<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{IdentityAwarePackagePage,PackageRefused,PackageServiceStatus,RawGate};
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final readonly class Settings implements PackageServiceStatus, IdentityAwarePackagePage {
	private ConfigurationStore $store;
	private RawGate $gate;

	/** Without an identity the caller holds no strong grant: the raw configuration stays read-only. */
	public function __construct(?ConfigurationStore $store = null, ?RawGate $gate = null, private ?ApiIdentity $identity = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->gate = $gate ?? Raw::gate();
	}

	public function forIdentity(ApiIdentity $identity): static {
		return new static($this->store,$this->gate,$identity);
	}

	public static function snapshot(DOMDocument $doc): array {
		return TelegrafPolicy::fromDocument($doc)->snapshot($doc);
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new TelegrafService($this->store,null,null,$this->gate))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'inputs'=>[],'output'=>null];
	}

	public function values(): array {
		$doc = $this->store->document();
		$policy = TelegrafPolicy::fromDocument($doc);
		return self::snapshot($doc) + ['status'=>$this->runtime(),
			'advanced'=>$this->gate->status(Raw::items($policy->record()),$this->identity,Raw::FIELDS),
			'issues'=>(new TelegrafConfiguration(new TelegrafCredentials($this->store),$this->gate))->issues($policy)];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$previous = TelegrafPolicy::fromDocument($doc);
		$revision = $fields['revision'] ?? null;
		if ($previous->snapshot($doc)['revision'] !== $revision) throw new DomainException('Telegraf settings changed. Reload before saving or applying.');
		unset($fields['revision']);
		if ($operation === 'confirmAdvanced' && !$fields) {
			$by = $this->gate->requireHolder($this->identity,'Confirming the additional configuration needs the Telegraf advanced privilege.');
			$this->gate->confirm(Raw::items($previous->record()),$by);
			return ['revision'=>$revision,'confirmed'=>true];
		}
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new TelegrafService($this->store,null,null,$this->gate))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new InvalidArgumentException('Unknown Telegraf operation or unexpected fields.');
		$before = Raw::items($previous->record());
		$wasTrusted = $this->gate->trusted($before);
		if (!$this->gate->held($this->identity)) {
			$stored = $previous->record()['rawConfig'] === '' ? [] : ['rawConfig'=>$previous->record()['rawConfig']];
			$fields = RawGate::carry($fields,$stored,Raw::FIELDS);
		}
		$replace = array_key_exists('password',$fields);
		$reference = $replace ? bin2hex(random_bytes(16)) : (isset($fields['username']) ? $previous->record()['credential'] : '');
		$policy = TelegrafPolicy::draft($fields,$doc,$reference);
		if (!$replace && $reference !== '' && $policy->audience() !== $previous->audience()) {
			throw new InvalidField('password','Re-enter the password for the changed collector, database or username.');
		}
		if ($replace) (new TelegrafCredentials($this->store))->install($policy,$fields['password']);
		$policy->write($doc);
		$this->gate->keep($before,Raw::items($policy->record()),$wasTrusted,$this->identity);
		return $policy->snapshot($doc);
	}
}
