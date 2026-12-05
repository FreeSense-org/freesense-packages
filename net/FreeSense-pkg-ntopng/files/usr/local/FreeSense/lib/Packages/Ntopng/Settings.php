<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return NtopngPolicy::fromDocument($doc)->snapshot($doc);
	}

	private function runtime(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new NtopngService($this->store))->status(); }
			catch (\RuntimeException|InvalidArgumentException|\JsonException) {}
		}
		return ['running'=>false,'state'=>'unavailable','revision'=>null,'listeners'=>[],'address'=>null];
	}

	public function serviceState(): string { return $this->runtime()['state']; }

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status'=>$this->runtime()];
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$previous = NtopngPolicy::fromDocument($doc);
		$revision = $fields['revision'] ?? null;
		if ($previous->snapshot($doc)['revision'] !== $revision) throw new DomainException('ntopng settings or interface assignments changed. Reload before continuing.');
		unset($fields['revision']);
		if ($operation !== 'save') {
			if ($fields !== []) throw new InvalidArgumentException('Unknown ntopng operation or extra fields.');
			LocalAdministrator::requireFreeBsd();
			$service = new NtopngService($this->store);
			return match ($operation) {
				'apply'=>$service->apply($doc,$revision), 'deleteData'=>$service->deleteData($doc),
				'reset'=>$service->reset($doc), 'geoip'=>$service->updateGeoIp($doc),
				default=>throw new InvalidArgumentException('Unknown ntopng operation or extra fields.'),
			};
		}
		$secrets = new NtopngSecrets($this->store);
		$password = $fields['password'] ?? null;
		$confirmation = $fields['passwordConfirm'] ?? '';
		$key = $fields['maxmindKey'] ?? null;
		unset($fields['password'],$fields['passwordConfirm'],$fields['maxmindKey']);
		if ($password !== null) NtopngSecrets::requirePassword($password,$confirmation);
		$passwordRef = $password !== null ? bin2hex(random_bytes(16)) : $previous->settings['passwordRef'];
		$keyRef = $key !== null ? bin2hex(random_bytes(16)) : (($fields['maxmindAccount'] ?? '') === '' ? '' : $previous->settings['maxmindKeyRef']);
		$policy = NtopngPolicy::draft($fields,$doc,$passwordRef,$keyRef);
		if ($password !== null) $secrets->install($passwordRef,'pw',$password);
		if ($key !== null && $keyRef !== '') $secrets->install($keyRef,'key',$key);
		$policy->write($doc);
		return $policy->snapshot($doc);
	}
}
