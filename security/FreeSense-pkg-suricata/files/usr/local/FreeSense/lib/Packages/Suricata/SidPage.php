<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > SID management: enable, disable, modify, drop and reject lists, and which list each interface uses for what. */
final readonly class SidPage implements PackagePage {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$labels = Service::labels($doc);
		$lists = [];
		foreach ($c->records('sidlist') as $index => $list) {
			$lists[] = ['index' => $index, 'name' => $list['name'], 'content' => $list['content'], 'lines' => count(Rules::tokens($list['content'], false)),
				'usedBy' => count(Store::using($c, 'sidlist', $list['name']))];
		}
		$interfaces = array_map(static fn(array $r): array => ['uuid' => $r['uuid'], 'descr' => $r['descr'] !== '' ? $r['descr'] : ($labels[$r['interface']] ?? $r['interface'])]
			+ array_intersect_key($r, array_flip(Config::SID_FILES)), $c->interfaces());
		return ['revision' => $c->revision(), 'lists' => $lists, 'interfaces' => $interfaces];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		unset($fields['revision']);
		$this->suricata->commit($doc, $revision, static function (Config $c) use ($operation, $fields): array {
			$lists = $c->records('sidlist');
			$rows = $c->interfaces();
			if ($operation === 'assign') {
				$index = array_search($fields['uuid'], array_column($rows, 'uuid'), true);
				if ($index === false) throw new PackageRefused('This Suricata interface no longer exists.');
				foreach (Config::SID_FILES as $key) $rows[$index][$key] = $fields[$key];
				return ['rule' => $rows];
			}
			$at = static function (int $i) use ($lists): int {
				if (!isset($lists[$i])) throw new InvalidField('index', 'This list no longer exists.');
				return $i;
			};
			if ($operation === 'listSave') {
				$name = trim($fields['name']);
				if (!Text::listName($name) || !str_ends_with($name, '.conf')) throw new InvalidField('name', 'Use a name that ends in .conf, for example enablesid-mine.conf.');
				foreach ($lists as $i => $list) {
					if ($list['name'] === $name && $i !== ($fields['index'] ?? -1)) throw new InvalidField('name', 'A list with this name exists.');
				}
				$record = ['name' => $name, 'content' => str_replace("\r\n", "\n", $fields['content'])];
				if (isset($fields['index'])) {
					$old = $lists[$at($fields['index'])]['name'];
					$lists[$fields['index']] = $record;
					foreach ($rows as $i => $row) foreach (Config::SID_FILES as $key) if ($row[$key] === $old) $rows[$i][$key] = $name;
				} else {
					$lists[] = $record;
				}
			} elseif ($operation === 'listDelete') {
				$old = $lists[$at($fields['index'])]['name'];
				unset($lists[$fields['index']]);
				foreach ($rows as $i => $row) foreach (Config::SID_FILES as $key) if ($row[$key] === $old) $rows[$i][$key] = '';
			} else {
				throw new \InvalidArgumentException('Unknown Suricata operation.');
			}
			return ['sidlist' => array_values($lists), 'rule' => $rows];
		}, static function (Config $before, Config $after) use ($operation, $fields): array {
			if ($operation === 'assign') return [$fields['uuid']];
			$names = $operation === 'listDelete' ? [$before->records('sidlist')[$fields['index']]['name'] ?? ''] : array_filter([$before->records('sidlist')[$fields['index'] ?? -1]['name'] ?? '', trim($fields['name'] ?? '')]);
			$uuids = [];
			foreach ($names as $name) array_push($uuids, ...Store::using($before, 'sidlist', $name));
			return array_values(array_unique($uuids));
		}, true);
		return ['saved' => true];
	}
}
