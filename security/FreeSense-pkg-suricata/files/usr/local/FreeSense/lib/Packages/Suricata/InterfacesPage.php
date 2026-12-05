<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Interfaces: the Suricata instance of each interface and all its settings, in the tabs of the 1.2 editor. */
final readonly class InterfacesPage implements PackagePage {
	/** The save operations and the editor sections each one writes (an operation takes at most 128 fields). */
	public const array GROUPS = [
		'saveSettings' => ['general', 'networks', 'blocking', 'logging', 'applogs', 'capture', 'stats', 'performance', 'advanced'],
		'saveEve' => ['eve'],
		'saveFlow' => ['flow', 'stream'],
		'saveParsers' => ['apps', 'parsers'],
	];
	/** Engine rule files a new interface starts with. */
	public const array STARTER_RULES = ['decoder-events.rules', 'stream-events.rules', 'http-events.rules', 'smtp-events.rules', 'dns-events.rules', 'tls-events.rules'];

	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	/** The setting names one save operation writes. @return list<string> */
	public static function fieldsOf(string $operation): array {
		$sections = Spec::sections();
		$names = [];
		foreach (self::GROUPS[$operation] as $id) array_push($names, ...$sections[$id][1]);
		return $names;
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$labels = Service::labels($doc);
		$used = array_column($c->interfaces(), 'interface');
		$sections = [];
		foreach (Spec::sections() as $id => [$title, $fields]) $sections[] = ['id' => $id, 'title' => $title, 'fields' => $fields];
		return ['revision' => $c->revision(), 'interfaces' => array_map(static fn(array $r): array => array_diff_key($r, array_flip(['rulesets', 'rule_sid_off', 'rule_sid_on', 'sid_action'])) + ['rulesets' => count($r['rulesets'])], $c->interfaces()),
			'roleLabels' => $labels, 'available' => array_values(array_diff(array_keys($labels), $used)), 'sections' => $sections, 'groups' => array_map(static fn(array $g): array => $g, self::GROUPS),
			'passlists' => array_column($c->records('passlist'), 'name'), 'suppresslists' => array_column($c->records('suppress'), 'name'), 'hook' => OverviewPage::hookEnabled($doc)];
	}

	private static function uuid(Config $c): string {
		$used = array_column($c->interfaces(), 'uuid');
		do {
			$uuid = (string)random_int(1000000, 4294967);
		} while (in_array($uuid, $used, true));
		return $uuid;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		unset($fields['revision']);
		$service = $this->suricata->service;
		if ($operation === 'create') {
			$uuid = '';
			$this->suricata->commit($doc, $revision, function (Config $c) use ($fields, $service, $doc, &$uuid): array {
				$role = $fields['interface'];
				$uuid = self::uuid($c);
				$row = Config::newInterface($uuid, $role);
				$row['descr'] = Service::labels($doc)[$role] ?? $role;
				$available = $service->categories($c);
				$row['rulesets'] = array_values(array_intersect(self::STARTER_RULES, $available));
				return ['rule' => [...$c->data['rule'], $row]];
			});
			return ['saved' => true, 'uuid' => $uuid];
		}
		$uuid = $fields['uuid'] ?? '';
		unset($fields['uuid']);
		$change = function (Config $c) use ($operation, $fields, $uuid): array {
			$rows = $c->interfaces();
			$index = array_search($uuid, array_column($rows, 'uuid'), true);
			if ($index === false) throw new PackageRefused('This Suricata interface no longer exists.');
			if ($operation === 'delete') {
				unset($rows[$index]);
				return ['rule' => array_values($rows)];
			}
			if ($operation === 'toggle') {
				$rows[$index]['enable'] = !$rows[$index]['enable'];
				return ['rule' => $rows];
			}
			if (!isset(self::GROUPS[$operation])) throw new \InvalidArgumentException('Unknown Suricata operation.');
			$allowed = [...self::fieldsOf($operation), ...($operation === 'saveSettings' ? ['interface'] : [])];
			foreach ($fields as $key => $value) {
				if (!in_array($key, $allowed, true)) throw new InvalidField($key, 'This setting is not part of this form.');
				$rows[$index][$key] = $value;
			}
			return ['rule' => $rows];
		};
		if ($operation === 'delete') {
			$this->suricata->commit($doc, $revision, $change);
			$service->forget($uuid);
			return ['saved' => true];
		}
		$this->suricata->commit($doc, $revision, $change, [$uuid]);
		return ['saved' => true];
	}
}
