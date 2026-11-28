<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;
use stdClass;

final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function validate(array $fields): array {
		return PackageRegistration::installed(dirname(__DIR__, 4))['andwatch']->draftFields('save', $fields);
	}

	/** @return array{MonitorPolicy, array<string, array>} */
	private static function draft(DOMDocument $doc): array {
		$packages = XmlFields::child($doc->documentElement, 'installedpackages');
		$section = $packages === null ? null : XmlFields::child($packages, 'andwatch');
		if ($section === null) {
			return [MonitorPolicy::empty(), []];
		}
		$saved = JsonInput::decode(XmlFields::text($section), 65536);
		if (!$saved instanceof stdClass || !($saved->fields ?? null) instanceof stdClass
			|| !($saved->bindings ?? null) instanceof stdClass || !is_array($saved->inactive ?? null)
			|| count(get_object_vars($saved)) !== 3) {
			throw new InvalidArgumentException('Invalid saved ANDwatch settings.');
		}
		$fields = self::validate(get_object_vars($saved->fields));
		$policy = MonitorPolicy::restore($fields['enabled'], $fields['interfaces'], get_object_vars($saved->bindings));
		$inactive = self::validate(['enabled' => false, 'interfaces' => $saved->inactive])['interfaces'];
		$preferences = array_column($inactive, null, 'role');
		if (count($preferences) !== count($inactive) || array_intersect_key($preferences, $policy->bindings)) {
			throw new InvalidArgumentException('Invalid saved ANDwatch interface preferences.');
		}
		return [$policy, $preferences];
	}

	public static function policy(DOMDocument $doc): MonitorPolicy {
		return self::draft($doc)[0];
	}

	public static function snapshot(DOMDocument $doc): array {
		[$policy, $preferences] = self::draft($doc);
		$assignments = InterfaceBinding::selectableInternalBindings($doc);
		$available = [];
		foreach ($assignments as $role => $binding) {
			$available[] = ['role' => $role, 'device' => $binding->device, 'label' => $binding->field('descr') ?: strtoupper($role)];
		}
		$rows = $policy->rows();
		foreach ($rows as &$row) {
			$role = $row['role'];
			$row['device'] = $policy->bindings[$role];
			$row['current'] = ($assignments[$role]->device ?? null) === $row['device'];
		}
		unset($row);
		$revision = hash('sha256', json_encode([$policy->enabled, $rows, $available, $preferences], JSON_THROW_ON_ERROR));
		return ['enabled' => $policy->enabled, 'interfaces' => $rows, 'availableInterfaces' => $available,
			'inactiveInterfaces' => array_values($preferences), 'revision' => $revision];
	}

	private function runtime(): array {
		$runtime = ['running' => false, 'state' => 'unavailable', 'revision' => null, 'workers' => []];
		if (PHP_OS === 'FreeBSD') {
			try {
				$runtime = (new MonitorService($this->store))->status();
			} catch (\RuntimeException|\InvalidArgumentException|\JsonException) {
			}
		}
		return $runtime;
	}

	public function serviceState(): string {
		return $this->runtime()['state'];
	}

	public function values(): array {
		return self::snapshot($this->store->document()) + ['runtime' => $this->runtime()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'apply' && array_keys($fields) === ['revision'] && is_string($fields['revision'])) {
			LocalAdministrator::requireFreeBsd();
			return (new MonitorService($this->store))->apply($doc, $fields['revision']);
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown ANDwatch operation.');
		}
		if (($fields['revision'] ?? null) !== self::snapshot($doc)['revision']) {
			throw new DomainException('The monitor settings or interface assignments changed. Refresh before saving.');
		}
		unset($fields['revision']);
		$fields = self::validate($fields);
		$policy = MonitorPolicy::draft($fields['enabled'], $fields['interfaces'], $doc);
		[$before, $preferences] = self::draft($doc);
		$inactive = array_diff_key(array_column($before->rows(), null, 'role') + $preferences, $policy->bindings);
		// Keep the most recently monitored roles within the form's bounded record count.
		$inactive = array_slice($inactive, 0, 32);
		$root = $doc->documentElement;
		$packages = XmlFields::child($root, 'installedpackages') ?? $root->appendChild($doc->createElement('installedpackages'));
		$section = XmlFields::child($packages, 'andwatch') ?? $packages->appendChild($doc->createElement('andwatch'));
		$section->textContent = json_encode([
			'fields' => ['enabled' => $policy->enabled, 'interfaces' => $policy->rows()],
			'bindings' => (object) $policy->bindings,
			'inactive' => array_values($inactive),
		], JSON_THROW_ON_ERROR);
		return self::snapshot($doc);
	}
}
