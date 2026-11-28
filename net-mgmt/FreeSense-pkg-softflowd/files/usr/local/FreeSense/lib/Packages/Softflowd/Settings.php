<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Softflowd;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(DOMDocument $doc): array {
		$policy = FlowPolicy::fromDocument($doc);
		$roles = InterfaceBinding::selectableBindings($doc);
		$devices = $labels = $indices = [];
		foreach ($roles as $name=>$binding) {
			$devices[$name] = $binding->device;
			$labels[$name] = $binding->field('descr') ?: strtoupper($name);
		}
		foreach ($policy->bindings as $name=>$device) {
			$indices[] = ['index'=>count($indices)+1,'role'=>$name,'device'=>$device,'current'=>($devices[$name] ?? null) === $device];
		}
		$revision = hash('sha256',json_encode([$policy->configured,$policy->fields,$policy->bindings,$devices],JSON_THROW_ON_ERROR));
		return $policy->fields + ['configured'=>$policy->configured,'revision'=>$revision,'availableRoles'=>array_keys($roles),
			'roleDevices'=>$devices,'roleLabels'=>$labels,'indices'=>$indices];
	}

	private function runtime(): array {
		$status = ['state'=>'unavailable','running'=>false,'revision'=>null,'workers'=>[]];
		if (PHP_OS === 'FreeBSD') {
			try { $status = (new FlowService($this->store))->status(); } catch (\RuntimeException|\InvalidArgumentException|\JsonException) {}
		}
		return $status;
	}

	public function serviceState(): string {
		return $this->runtime()['state'];
	}

	public function values(): array {
		return self::snapshot($this->store->document()) + ['status' => $this->runtime()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'apply' && array_keys($fields) === ['revision'] && is_string($fields['revision'])) {
			LocalAdministrator::requireFreeBsd();
			return (new FlowService($this->store))->apply($doc,$fields['revision']);
		}
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown softflowd operation.');
		$before = self::snapshot($doc);
		if (($fields['revision'] ?? null) !== $before['revision']) {
			throw new DomainException('The settings or assigned interfaces changed. Refresh before saving.');
		}
		unset($fields['revision']);
		FlowPolicy::draft($fields,$doc)->write($doc);
		return self::snapshot($doc);
	}
}
