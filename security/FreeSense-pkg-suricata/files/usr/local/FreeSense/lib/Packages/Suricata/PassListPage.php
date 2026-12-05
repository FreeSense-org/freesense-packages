<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Pass lists: addresses that are never blocked, and the networks used as home net and external net. */
final readonly class PassListPage implements PackagePage {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$lists = [];
		foreach ($c->records('passlist') as $index => $list) {
			$lists[] = ['index' => $index] + $list + ['resolved' => count(Lists::addresses($doc, $list)), 'usedBy' => count(Store::using($c, 'passlist', $list['name']))];
		}
		$default = Lists::addresses($doc, null);
		return ['revision' => $c->revision(), 'lists' => $lists, 'default' => ['addresses' => array_slice($default, 0, 200), 'count' => count($default)]];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		unset($fields['revision']);
		$this->suricata->commit($doc, $revision, static function (Config $c) use ($operation, $fields): array {
			$lists = $c->records('passlist');
			$rows = $c->interfaces();
			if (isset($fields['index']) && !isset($lists[$fields['index']])) throw new InvalidField('index', 'This list no longer exists.');
			if ($operation === 'listDelete') {
				$old = $lists[$fields['index']]['name'];
				unset($lists[$fields['index']]);
				foreach ($rows as $i => $row) {
					foreach (['homelistname', 'externallistname', 'passlistname'] as $key) if ($row[$key] === $old) $rows[$i][$key] = 'default';
				}
				return ['passlist' => array_values($lists), 'rule' => $rows];
			}
			if ($operation !== 'listSave') throw new \InvalidArgumentException('Unknown Suricata operation.');
			$name = trim($fields['name']);
			if (!Text::listName($name) || $name === 'default' || $name === 'none') throw new InvalidField('name', 'Use letters, digits, dot, dash and underscore; "default" and "none" are reserved.');
			foreach ($lists as $i => $list) {
				if ($list['name'] === $name && $i !== ($fields['index'] ?? -1)) throw new InvalidField('name', 'A list with this name exists.');
			}
			$addresses = [];
			foreach (Text::lines($fields['addresses']) as $line) {
				$canonical = Text::address($line) ?? throw new InvalidField('addresses', '"' . substr($line, 0, 60) . '" is not an IP address or network.');
				$addresses[$canonical] = true;
			}
			$record = ['name' => $name, 'descr' => trim($fields['descr']), 'addresses' => array_keys($addresses)];
			foreach (Config::PASS_FLAGS as $flag) $record[$flag] = $fields[$flag];
			if (isset($fields['index'])) {
				$old = $lists[$fields['index']]['name'];
				$lists[$fields['index']] = $record;
				foreach ($rows as $i => $row) {
					foreach (['homelistname', 'externallistname', 'passlistname'] as $key) if ($row[$key] === $old) $rows[$i][$key] = $name;
				}
			} else {
				$lists[] = $record;
			}
			return ['passlist' => array_values($lists), 'rule' => $rows];
		}, static function (Config $before, Config $after) use ($operation, $fields): array {
			$name = $before->records('passlist')[$fields['index'] ?? -1]['name'] ?? '';
			return $name === '' ? [] : Store::using($before, 'passlist', $name);
		}, true);
		return ['saved' => true];
	}
}
