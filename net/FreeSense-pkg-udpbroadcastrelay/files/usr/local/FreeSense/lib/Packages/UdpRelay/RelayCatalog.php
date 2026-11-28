<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\UdpRelay;

use DOMDocument;
use FreeSense\Config\JsonInput;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;
use stdClass;

/** Stable native relay IDs and the exact logical/physical links approved for each independent instance. */
final class RelayCatalog {
	private array $instances = [];
	private array $commands;

	public function __construct(public bool $enabled = false) {
		$registration = PackageRegistration::installed(dirname(__DIR__, 4))['udp-broadcast-relay'] ?? null;
		$this->commands = $registration?->commands ?? throw new RuntimeException('The UDP relay form registration is unavailable.');
	}

	public function fields(string $operation, array $input): array {
		$schema = $this->commands['package.udp-broadcast-relay.' . $operation]['fields'] ?? null;
		if ($schema === null) {
			throw new InvalidArgumentException('Unknown UDP relay operation.');
		}
		unset($schema['revision']);
		if (array_diff_key($input, $schema) || array_diff_key($schema, $input)) {
			throw new InvalidArgumentException('Supply exactly the registered relay fields.');
		}
		$result = [];
		foreach ($schema as $field => $spec) {
			try {
				$result[$field] = ScalarInput::normalize($input[$field], $spec, false);
			} catch (InvalidArgumentException $e) {
				throw new InvalidField($field, $e->getMessage());
			}
		}
		return $result;
	}

	public static function decode(string $json): self {
		$data = JsonInput::decode($json, 131072);
		if (!$data instanceof stdClass || array_keys(get_object_vars($data)) !== ['enabled', 'instances'] || !is_bool($data->enabled)
			|| !is_array($data->instances) || count($data->instances) > 63) {
			throw new InvalidArgumentException('Invalid saved UDP relay catalog.');
		}
		$catalog = new self($data->enabled);
		foreach ($data->instances as $entry) {
			if (!$entry instanceof stdClass || !is_array($entry->devices ?? null)) {
				throw new InvalidArgumentException('Invalid saved relay instance.');
			}
			$fields = get_object_vars($entry);
			unset($fields['devices']);
			$row = $catalog->fields('instance', $fields);
			$id = $row['id'];
			if (!$id || isset($catalog->instances[$id]) || count($row['roles']) !== count($entry->devices)
				|| !array_is_list($entry->devices) || count(array_unique($entry->devices, SORT_REGULAR)) !== count($entry->devices)) {
				throw new InvalidArgumentException('Invalid saved relay ID or interface bindings.');
			}
			foreach ($entry->devices as $dev) {
				if (!is_string($dev) || !InterfaceBinding::validDevice($dev)) {
					throw new InvalidArgumentException('Invalid recorded relay device.');
				}
			}
			$catalog->put($row + ['devices' => $entry->devices]);
		}
		return $catalog;
	}

	public function saveInstance(array $fields, DOMDocument $doc): void {
		$row = $this->fields('instance', $fields);
		if ($row['id'] === 0) {
			$open = array_diff(range(1, 63), array_keys($this->instances));
			if (!$open) {
				throw new InvalidField('id', 'All 63 relay IDs are in use.');
			}
			$row['id'] = reset($open);
		} elseif (!isset($this->instances[$row['id']])) {
			throw new InvalidField('id', 'Select a current relay instance.');
		}
		try {
			$devices = InterfaceBinding::internalDevices($doc, $row['roles']);
		} catch (InvalidArgumentException) {
			throw new InvalidField('roles', 'Choose separately assigned, enabled internal interfaces.');
		}
		$this->put($row + ['devices' => $devices]);
	}

	private function put(array $row): void {
		foreach ($this->instances as $other) {
			if ($row['id'] !== $other['id'] && $row['enabled'] && $other['enabled'] && $row['port'] === $other['port']
				&& (array_intersect($row['roles'], $other['roles']) || array_intersect($row['devices'], $other['devices']))) {
				throw new InvalidField('port', 'Another enabled instance uses this UDP port on a selected interface.');
			}
		}
		$this->instances[$row['id']] = $row;
		ksort($this->instances, SORT_NUMERIC);
	}

	public function remove(int $id): void {
		if (!isset($this->instances[$id])) {
			throw new InvalidField('id', 'Select a current relay instance.');
		}
		unset($this->instances[$id]);
	}

	public function data(): array {
		return ['enabled' => $this->enabled, 'instances' => array_values($this->instances)];
	}
}
