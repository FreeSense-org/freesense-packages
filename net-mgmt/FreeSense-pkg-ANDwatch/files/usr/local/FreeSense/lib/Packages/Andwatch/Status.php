<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final readonly class Status implements PackageQueryPage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$approved = (new MonitorService($this->store))->approvedPolicy();
		$current = InterfaceBinding::selectableInternalBindings($this->store->document());
		$interfaces = [];
		foreach ($approved?->bindings ?? [] as $role => $device) {
			if (($current[$role]->device ?? null) === $device) {
				$interfaces[$role] = ['role' => $role, 'device' => $device, 'label' => $current[$role]->field('descr') ?: strtoupper($role)];
			}
		}
		$role = $query['role'] ?? array_key_first($interfaces);
		$historical = ($query['history'] ?? 'current') === 'historical';
		$rows = ['records' => [], 'truncated' => false];
		if ($role !== null) {
			$selection = $interfaces[$role] ?? throw new InvalidField('role', 'Select a currently approved monitoring interface.');
			$args = ['/usr/bin/timeout', '-s', 'KILL', '4', '/usr/local/bin/andwatch-query', '-L', MonitorRuntime::DATA];
			if ($historical) {
				$args[] = '-a';
			}
			$args[] = $selection['device'];
			try {
				$result = CommandOutput::read($args, 2097152);
			} catch (\RuntimeException) {
				throw new FormError(503, 'unavailable', 'The ANDwatch record database is unavailable.');
			}
			if ($result->exitCode !== 0) {
				throw new FormError(503, 'unavailable', 'The ANDwatch record database is unavailable.');
			}
			$rows = Records::parse($result->stdout);
		}
		$rows['records'] = Records::search($rows['records'], $query['field'] ?? 'any', $query['mode'] ?? 'text', $query['search'] ?? '');
		return ['availableInterfaces' => array_values($interfaces), 'role' => $role, 'historical' => $historical] + $rows;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The ANDwatch database page is read-only.');
	}
}
