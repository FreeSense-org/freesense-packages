<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;

/** Services > Threat Shield > Clients and services: per-client profiles, network-wide blocked services and the unblock schedules. */
final readonly class ClientsPage implements PackagePage {
	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	public function values(): array {
		$config = $this->shield->current();
		$profiles = [];
		foreach ($config->records('clients') as $index => $client) {
			$profiles[] = ['index' => $index, 'schedule_days' => self::encode($client['schedule_days'])] + $client;
		}
		$services = [];
		foreach (ServiceCatalog::all() as $id => [$name, $group]) $services[] = ['id' => $id, 'name' => $name, 'group' => $group];
		return ['revision' => $config->revision(), 'profiles' => $profiles, 'services' => $services, 'blocked_services' => $config->get('blocked_services'),
			'services_schedule_enable' => $config->get('services_schedule_enable'), 'services_schedule_tz' => $config->get('services_schedule_tz'),
			'services_schedule_days' => self::encode($config->get('services_schedule_days'))];
	}

	/** Schedule days as the "day|start|end" strings of the forms. */
	public static function encode(array $days): array {
		return array_map(static fn(array $d): string => $d['day'] . '|' . $d['start'] . '|' . $d['end'], $days);
	}

	/** @return list<array{day:string,start:string,end:string}> */
	public static function decode(array $rows, string $field): array {
		$days = [];
		foreach ($rows as $row) {
			$parts = explode('|', $row);
			if (count($parts) !== 3) throw new InvalidField($field, 'Each schedule day needs a day, a start and an end time.');
			$days[] = ['day' => $parts[0], 'start' => $parts[1], 'end' => $parts[2]];
		}
		return $days;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$this->shield->commit($doc, $fields['revision'], function (ShieldConfig $config) use ($operation, $fields): array {
			$clients = $config->records('clients');
			$at = static function (int $index) use ($clients): int {
				if (!isset($clients[$index])) throw new InvalidField('index', 'This profile no longer exists.');
				return $index;
			};
			switch ($operation) {
				case 'profileSave':
					$row = ['name' => trim($fields['name']), 'ids' => ShieldText::items(implode(' ', $fields['ids'])), 'filtering' => $fields['filtering'],
						'blocked_services' => array_values(array_unique($fields['blocked_services'])), 'schedule_enable' => $fields['schedule_enable'],
						'schedule_tz' => $fields['schedule_tz'], 'schedule_days' => self::decode($fields['schedule_days'], 'schedule_days')];
					if ($row['ids'] === [] || array_any($row['ids'], static fn(string $id): bool => !ShieldText::clientId($id))) {
						throw new InvalidField('ids', 'Enter 1 to 20 IP addresses, networks or host names.');
					}
					$index = isset($fields['index']) ? $at($fields['index']) : null;
					foreach ($clients as $i => $client) {
						if ($i !== $index && $client['name'] === $row['name']) throw new InvalidField('name', 'A profile with this name exists.');
					}
					if ($index === null) $clients[] = $row;
					else $clients[$index] = $row;
					return ['clients' => $clients];
				case 'profileDelete':
					unset($clients[$at($fields['index'])]);
					return ['clients' => array_values($clients)];
				case 'servicesSave':
					return ['blocked_services' => array_values(array_unique($fields['blocked_services'])), 'services_schedule_enable' => $fields['services_schedule_enable'],
						'services_schedule_tz' => $fields['services_schedule_tz'], 'services_schedule_days' => self::decode($fields['services_schedule_days'], 'services_schedule_days')];
			}
			throw new \InvalidArgumentException('Unknown Threat Shield operation.');
		});
		return ['saved' => true];
	}
}
