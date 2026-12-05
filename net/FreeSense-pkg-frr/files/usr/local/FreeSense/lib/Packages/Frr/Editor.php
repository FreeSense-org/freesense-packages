<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/** Validate and store submitted forms in the pinned element layout. A list entry is addressed by its position (`id`). */
final class Editor {
	private const int MAX_ENTRIES = 2000;
	private const int MAX_ROWS = 200;
	private const int MAX_TEXT = 262144;

	/** Normalize one submitted record to stored text; every problem is reported on the field that caused it. */
	public static function normalize(array $fields, array $input, Context $context, string $prefix = ''): array {
		$out = [];
		foreach ($fields as $name => $spec) {
			$value = $input[$name] ?? null;
			if ($spec['type'] === 'rows') {
				$rows = [];
				if ($value !== null && (!is_array($value) || !array_is_list($value) || count($value) > self::MAX_ROWS)) {
					throw new InvalidField($prefix . $name, 'Enter the rows as a list.');
				}
				foreach ($value ?? [] as $index => $row) {
					if (!is_array($row)) {
						throw new InvalidField($prefix . $name, 'Enter each row as a record.');
					}
					$clean = self::normalize($spec['fields'], $row, $context, $name . ' ' . ($index + 1) . ' · ');
					if ($clean !== []) {
						$rows[] = $clean;
					}
				}
				if ($rows !== []) {
					$out[$name] = $rows;
				}
				continue;
			}
			$field = $prefix . $name;
			if ($spec['type'] === 'b') {
				if ($value === true || $value === 'on') {
					$out[$name] = 'on';
				}
				continue;
			}
			if ($value === null || $value === '') {
				continue;
			}
			if (!is_string($value)) {
				throw new InvalidField($field, 'Enter text.');
			}
			if ($spec['type'] !== 'x') {
				$value = trim($value);
				if ($value === '') {
					continue;
				}
			}
			$problem = match ($spec['type']) {
				't' => strlen($value) > $spec['max'] ? 'Enter at most ' . $spec['max'] . ' characters.' : Rules::check($spec['rule'], $value),
				'n' => preg_match('/\A[0-9]{1,10}\z/', $value) !== 1 || (int)$value < $spec['min'] || (int)$value > $spec['top']
					? 'Enter a number from ' . $spec['min'] . ' to ' . $spec['top'] . '.' : null,
				'e' => array_key_exists($value, $spec['choices']) ? null : 'Select a listed value.',
				'r' => self::reference($spec['kind'], $value, $context),
				'x' => strlen($value) > self::MAX_TEXT || str_contains($value, "\0") ? 'The text is too long or not text.' : null,
			};
			if ($problem !== null) {
				throw new InvalidField($field, $problem);
			}
			$out[$name] = $spec['type'] === 'x' ? str_replace("\r", '', $value) : $value;
		}
		return $out;
	}

	private static function reference(string $kind, string $value, Context $context): ?string {
		if ($value === 'none') {
			return null;
		}
		if ($kind === 'carp') {
			return preg_match('/\A_vip[0-9a-f]{1,16}\z/', $value) === 1 ? null : 'Select a listed CARP address.';
		}
		if ($kind === 'nexthop' && Rules::ip($value)) {
			return null;
		}
		if ($kind === 'bfdpeer' && Rules::ip($value)) {
			return null;
		}
		return in_array($value, $context->choices($kind), true) ? null : 'Select an existing entry.';
	}

	/** Cross-field rules of one form after normalizing a record. */
	private static function check(string $id, array $record, array $entries, ?int $position): void {
		$form = Spec::forms()[$id];
		if ($id === 'bgp' && isset($record['enable']) && !isset($record['asnum'])) {
			throw new InvalidField('asnum', 'Enter the local AS number to enable BGP.');
		}
		if ($form['kind'] !== 'list') {
			return;
		}
		foreach (explode('+', $form['key']) as $key) {
			if (!isset($record[$key])) {
				throw new InvalidField($key, 'Enter a value.');
			}
		}
		if ($id === 'routemaps' && !isset($record['action'])) {
			throw new InvalidField('action', 'Select permit or deny.');
		}
		$identity = static fn(array $entry): string => implode('+', array_map(static fn(string $key): string => $entry[$key] ?? '', explode('+', $form['key'])));
		foreach ($entries as $index => $other) {
			if ($index !== $position && $identity($other) === $identity($record)) {
				throw new InvalidField(explode('+', $form['key'])[0], 'This ' . $form['item'] . ' already exists.');
			}
		}
	}

	/** Every reference to a named object of `$kind` in all forms, as "form: field" strings. */
	public static function usage(DOMDocument $doc, string $kind, string $name): array {
		$found = [];
		foreach (Spec::forms() as $id => $form) {
			$records = $form['kind'] === 'record' ? [Store::read($doc, $id)] : Store::read($doc, $id);
			foreach ($records as $record) {
				foreach ($form['fields'] as $field => $spec) {
					if ($spec['type'] === 'r' && $spec['kind'] === $kind && ($record[$field] ?? null) === $name) {
						$found[$form['tab'] . ' · ' . $spec['label']] = true;
					}
				}
			}
		}
		return array_keys($found);
	}

	/** @return array<string,string> form id => reference kind of the objects it defines */
	private const array DEFINES = ['acls' => 'acl', 'prefixes' => 'prefix', 'routemaps' => 'routemap', 'bgpAspaths' => 'aspath',
		'bgpCommunities' => 'community', 'bfdProfiles' => 'bfdprofile', 'bfdPeers' => 'bfdpeer', 'bgpNeighbors' => 'neighborgroup'];

	private static function keepSecrets(array $fields, array $input, array $old): array {
		foreach ($fields as $name => $field) {
			if (Store::secret($field) && ($input[$name] ?? null) === Store::MASK) {
				if (!isset($old[$name])) throw new InvalidField($name, 'Enter a value.');
				$input[$name] = $old[$name];
			}
		}
		// Rows may be reordered. A saved TCP MD5 key belongs to its source and destination, never to a row number.
		if (isset($fields['row']['fields']['tcpsigpw']) && is_array($input['row'] ?? null)) {
			foreach ($input['row'] as $index => $row) {
				if (!is_array($row) || ($row['tcpsigpw'] ?? null) !== Store::MASK) continue;
				$matches = array_values(array_filter($old['row'] ?? [], static fn(array $saved): bool =>
					($row['tcpsigsrc'] ?? null) === ($saved['tcpsigsrc'] ?? null) && ($row['tcpsigdst'] ?? null) === ($saved['tcpsigdst'] ?? null)));
				if (count($matches) !== 1 || !isset($matches[0]['tcpsigpw'])) throw new InvalidField('row', 'Enter a value.');
				$input['row'][$index]['tcpsigpw'] = $matches[0]['tcpsigpw'];
			}
		}
		return $input;
	}

	public static function saveRecord(DOMDocument $doc, string $id, array $input): void {
		$form = Spec::forms()[$id];
		$input = self::keepSecrets($form['fields'], $input, Store::read($doc, $id));
		$record = self::normalize($form['fields'], $input, Context::fromDocument($doc));
		self::check($id, $record, [], null);
		Store::write($doc, $id, $record);
	}

	public static function saveEntry(DOMDocument $doc, string $id, array $input): void {
		$form = Spec::forms()[$id];
		$entries = Store::read($doc, $id);
		$position = $input['id'] ?? null;
		unset($input['id']);
		if ($position !== null && (!is_int($position) || $position < 0 || $position >= count($entries))) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		if ($position === null && count($entries) >= self::MAX_ENTRIES) {
			throw new InvalidField('id', 'Too many entries.');
		}
		$input = self::keepSecrets($form['fields'], $input, $position === null ? [] : $entries[$position]);
		$record = self::normalize($form['fields'], $input, Context::fromDocument($doc));
		self::check($id, $record, $entries, $position);
		if ($position !== null) {
			$renamed = isset(self::DEFINES[$id]) && !str_contains($form['key'], '+') && ($entries[$position][$form['key']] ?? null) !== $record[$form['key']];
			if ($renamed) {
				$old = $entries[$position][$form['key']];
				$users = self::usage($doc, self::DEFINES[$id], $old);
				if ($users !== []) {
					throw new InvalidField($form['key'], 'The name is used by ' . implode(', ', $users) . '. Change those first.');
				}
			}
		}
		Store::write($doc, $id, $record, $position);
	}

	public static function removeEntry(DOMDocument $doc, string $id, int $position): void {
		$form = Spec::forms()[$id];
		$entries = Store::read($doc, $id);
		if (!isset($entries[$position])) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		if (isset(self::DEFINES[$id]) && !str_contains($form['key'], '+')) {
			$users = self::usage($doc, self::DEFINES[$id], $entries[$position][$form['key']]);
			if ($users !== []) {
				throw new InvalidField('id', 'It is used by ' . implode(', ', $users) . '.');
			}
		}
		if ($id === 'routemaps') {
			$name = $entries[$position]['name'];
			$users = self::usage($doc, 'routemap', $name);
			$others = array_filter($entries, static fn(array $entry, int $index): bool => $index !== $position && $entry['name'] === $name, ARRAY_FILTER_USE_BOTH);
			if ($users !== [] && $others === []) {
				throw new InvalidField('id', 'It is used by ' . implode(', ', $users) . '.');
			}
		}
		Store::write($doc, $id, [], $position);
	}
}
