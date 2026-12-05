<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Suppress lists: alert suppression and event filters, applied to the interfaces that use the list. */
final readonly class SuppressPage implements PackagePage {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		$c = $this->suricata->current();
		$lists = [];
		foreach ($c->records('suppress') as $index => $list) {
			$lists[] = ['index' => $index] + $list + ['entries' => count(array_filter(Text::lines($list['rules']), static fn(string $l): bool => $l[0] !== '#')),
				'usedBy' => count(Store::using($c, 'suppress', $list['name']))];
		}
		return ['revision' => $c->revision(), 'lists' => $lists];
	}

	/** The `suppress` line that hides one rule, optionally for one address. */
	public static function line(int $gid, int $sid, string $track, string $ip): string {
		return "suppress gen_id $gid, sig_id $sid" . ($track !== '' && $ip !== '' ? ", track $track, ip $ip" : '');
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'];
		unset($fields['revision']);
		$this->suricata->commit($doc, $revision, static function (Config $c) use ($operation, $fields): array {
			$lists = $c->records('suppress');
			$rows = $c->interfaces();
			if (isset($fields['index']) && !isset($lists[$fields['index']])) throw new InvalidField('index', 'This list no longer exists.');
			if ($operation === 'listDelete') {
				$old = $lists[$fields['index']]['name'];
				unset($lists[$fields['index']]);
				foreach ($rows as $i => $row) if ($row['suppresslistname'] === $old) $rows[$i]['suppresslistname'] = 'default';
				return ['suppress' => array_values($lists), 'rule' => $rows];
			}
			if ($operation !== 'listSave') throw new \InvalidArgumentException('Unknown Suricata operation.');
			$name = trim($fields['name']);
			if (!Text::listName($name) || $name === 'default' || $name === 'none') throw new InvalidField('name', 'Use letters, digits, dot, dash and underscore; "default" and "none" are reserved.');
			foreach ($lists as $i => $list) {
				if ($list['name'] === $name && $i !== ($fields['index'] ?? -1)) throw new InvalidField('name', 'A list with this name exists.');
			}
			$lines = Text::lines($fields['rules']);
			foreach ($lines as $line) {
				if (!Config::suppressLine($line)) throw new InvalidField('rules', '"' . substr($line, 0, 60) . '" is not a suppress, event_filter, rate_filter or threshold entry.');
			}
			$record = ['name' => $name, 'descr' => trim($fields['descr']), 'rules' => implode("\n", $lines)];
			if (isset($fields['index'])) {
				$old = $lists[$fields['index']]['name'];
				$lists[$fields['index']] = $record;
				foreach ($rows as $i => $row) if ($row['suppresslistname'] === $old) $rows[$i]['suppresslistname'] = $name;
			} else {
				$lists[] = $record;
			}
			return ['suppress' => array_values($lists), 'rule' => $rows];
		}, static function (Config $before, Config $after) use ($fields): array {
			$name = $before->records('suppress')[$fields['index'] ?? -1]['name'] ?? '';
			return $name === '' ? [] : Store::using($before, 'suppress', $name);
		}, true);
		return ['saved' => true];
	}
}
