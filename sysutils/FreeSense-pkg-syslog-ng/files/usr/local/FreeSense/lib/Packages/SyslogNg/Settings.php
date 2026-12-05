<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\LocalAdministrator;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		return SyslogPolicy::fromDocument($doc)->snapshot(SyslogPolicy::choices($doc),SyslogPolicy::pki($doc));
	}

	private function status(): array {
		if (PHP_OS === 'FreeBSD') {
			try { return (new SyslogService($this->store))->status(); }
			catch (\RuntimeException|\InvalidArgumentException|\JsonException) {}
		}
		return ['state'=>'unavailable','running'=>false,'revision'=>null,'listeners'=>[]];
	}

	public function values(): array { return self::snapshot($this->store->document()) + ['status'=>$this->status()]; }
	public function serviceState(): string { return $this->status()['state']; }

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (!is_string($fields['revision'] ?? null)) throw new \InvalidArgumentException('Expected a Syslog-ng edit revision.');
		$revision = $fields['revision'];
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return (new SyslogService($this->store))->apply($doc,$revision);
		}
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Syslog-ng settings operation.');
		return SyslogPolicy::fromDocument($doc)->replace($doc,$revision,$fields);
	}
}
