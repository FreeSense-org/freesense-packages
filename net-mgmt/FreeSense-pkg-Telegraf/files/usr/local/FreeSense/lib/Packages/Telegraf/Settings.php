<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return TelegrafPolicy::fromDocument($doc)->snapshot($doc);
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new TelegrafService($this->store))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'inputs'=>[],'output'=>null];
	}

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status'=>$this->runtime()];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$previous = TelegrafPolicy::fromDocument($doc);
		$revision = $fields['revision'] ?? null;
		if ($previous->snapshot($doc)['revision'] !== $revision) throw new DomainException('Telegraf settings changed. Reload before saving or applying.');
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new TelegrafService($this->store))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new InvalidArgumentException('Unknown Telegraf operation or unexpected fields.');
		$replace = array_key_exists('password',$fields);
		$reference = $replace ? bin2hex(random_bytes(16)) : (isset($fields['username']) ? $previous->record()['credential'] : '');
		$policy = TelegrafPolicy::draft($fields,$doc,$reference);
		if (!$replace && $reference !== '' && $policy->audience() !== $previous->audience()) {
			throw new InvalidField('password','Re-enter the password for the changed collector, database or username.');
		}
		if ($replace) (new TelegrafCredentials($this->store))->install($policy,$fields['password']);
		$policy->write($doc);
		return $policy->snapshot($doc);
	}
}
