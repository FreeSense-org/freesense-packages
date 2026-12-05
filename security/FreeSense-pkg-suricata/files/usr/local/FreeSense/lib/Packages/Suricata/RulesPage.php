<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Rules: the rules of one category for one interface with their state and action, and the per-rule choices. */
final readonly class RulesPage implements PackageQueryPage {
	public const int PAGE_SIZE = 50;
	public const array STATES = ['all', 'enabled', 'disabled'];

	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$service = $this->suricata->service;
		$rows = $c->interfaces();
		$row = null;
		foreach ($rows as $candidate) if ($candidate['uuid'] === ($query['uuid'] ?? '')) $row = $candidate;
		$row ??= $rows[0] ?? null;
		$all = $service->categories($c);
		$category = in_array($query['category'] ?? '', $all, true) ? $query['category'] : ($row['rulesets'][0] ?? ($all[0] ?? ''));
		$state = in_array($query['state'] ?? 'all', self::STATES, true) ? ($query['state'] ?? 'all') : 'all';
		$page = max(1, (int)($query['page'] ?? 1));
		$needle = strtolower((string)($query['q'] ?? ''));
		$labels = Service::labels($doc);
		$result = ['revision' => $c->revision(), 'interfaces' => array_map(static fn(array $r): array => ['uuid' => $r['uuid'], 'descr' => $r['descr'] !== '' ? $r['descr'] : ($labels[$r['interface']] ?? $r['interface'])], $rows),
			'categories' => array_map(static fn(string $n): array => ['name' => $n, 'active' => $row !== null && in_array($n, $row['rulesets'], true)], $all),
			'uuid' => $row['uuid'] ?? '', 'category' => $category, 'state' => $state, 'page' => $page, 'rules' => [], 'more' => false, 'total' => 0, 'counts' => ['enabled' => 0, 'disabled' => 0]];
		if ($row === null || $category === '') return $result;
		$rules = $service->builder()->effective($c, $row, [$category])['rules'];
		$matched = [];
		foreach ($rules as $key => $rule) {
			$result['counts'][$rule['disabled'] ? 'disabled' : 'enabled']++;
			if ($state !== 'all' && ($state === 'enabled') === $rule['disabled']) continue;
			if ($needle !== '' && !str_contains(strtolower("{$rule['msg']} {$rule['sid']} {$rule['classtype']}"), $needle)) continue;
			$matched[$key] = $rule;
		}
		$result['total'] = count($matched);
		$slice = array_slice($matched, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE + 1, true);
		$result['more'] = count($slice) > self::PAGE_SIZE;
		foreach (array_slice($slice, 0, self::PAGE_SIZE, true) as $key => $rule) {
			$result['rules'][] = Rules::summary($rule) + ['disabled' => $rule['disabled'], 'key' => $key, 'override' => ['state' => in_array($key, $row['rule_sid_on'], true) ? 'on' : (in_array($key, $row['rule_sid_off'], true) ? 'off' : 'default'),
				'action' => $row['sid_action'][$key] ?? 'default']];
		}
		return $result;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$known = $this->suricata->service->categories($this->suricata->config($doc));
		$service = $this->suricata->service;
		$this->suricata->commit($doc, $fields['revision'], function (Config $c) use ($operation, $fields, $known, $service): array {
			$rows = $c->interfaces();
			$index = array_search($fields['uuid'], array_column($rows, 'uuid'), true);
			if ($index === false) throw new PackageRefused('This Suricata interface no longer exists.');
			$row = $rows[$index];
			$on = array_flip($row['rule_sid_on']);
			$off = array_flip($row['rule_sid_off']);
			$action = $row['sid_action'];
			if ($operation === 'set') {
				$key = $fields['key'];
				if (!Text::sidKey($key)) throw new InvalidField('key', 'Invalid rule.');
				unset($on[$key], $off[$key], $action[$key]);
				if ($fields['state'] === 'on') $on[$key] = true;
				if ($fields['state'] === 'off') $off[$key] = true;
				if ($fields['action'] !== 'default') $action[$key] = $fields['action'];
			} elseif ($operation === 'bulk') {
				if (!in_array($fields['category'], $known, true)) throw new InvalidField('category', 'Choose an installed rule category.');
				$rules = $service->builder()->effective($c, $row, [$fields['category']])['rules'];
				foreach ($rules as $key => $rule) {
					unset($on[$key], $off[$key]);
					if ($fields['action'] === 'reset') {
						unset($action[$key]);
					} elseif ($fields['action'] === 'on') {
						$on[$key] = true;
					} else {
						$off[$key] = true;
					}
				}
			} else {
				throw new \InvalidArgumentException('Unknown Suricata operation.');
			}
			$rows[$index]['rule_sid_on'] = array_map('strval', array_keys($on));
			$rows[$index]['rule_sid_off'] = array_map('strval', array_keys($off));
			$rows[$index]['sid_action'] = $action;
			return ['rule' => $rows];
		}, [$fields['uuid']], true);
		return ['saved' => true];
	}
}
