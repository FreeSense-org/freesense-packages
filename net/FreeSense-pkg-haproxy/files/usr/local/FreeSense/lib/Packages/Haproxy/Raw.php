<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/**
 * The raw-text fields of the forms: text that reaches haproxy.cfg (which HAProxy reads as root) or the Lua interpreter without a typed
 * check. Setting or changing them needs the strong grant {@see Raw::GRANT}, and the renderer writes them only while a holder of the grant
 * has confirmed exactly this content ({@see RawTrust}). The ordinary page grant never reaches them.
 *
 * Covered: the global and per-frontend and per-backend pass-through text areas, bind, SNI, certificate-list and per-server option lines,
 * the Custom action and Custom acl rows, and every file that is not an error file (Lua scripts and files written to disk).
 */
final class Raw {
	public const string GRANT = 'page-services-haproxy-advanced';

	/** Scalar fields by form. */
	private const array SCALARS = [
		'global' => ['advanced'],
		'frontends' => ['advanced_bind', 'advanced', 'dcertadv', 'ssl_crtlist_advanced', 'sslsnifilter'],
		'backends' => ['advanced', 'advanced_backend'],
	];

	/** Row member fields by form and rows field, and the member that identifies a row. */
	private const array ROWS = [
		'frontends' => ['a_extaddr' => [['extaddr_advanced'], ['extaddr', 'extaddr_port']]],
		'backends' => ['ha_servers' => [['advanced'], ['name']]],
	];

	/** Rows of free text directives: form => rows field => the member that holds `custom`. */
	private const array CUSTOM = [
		'frontends' => ['ha_acls' => 'expression', 'a_actionitems' => 'action'],
		'backends' => ['a_acl' => 'expression', 'a_actionitems' => 'action'],
	];

	/** The file types other than the error file. */
	private const array FILE_TYPES = ['luascript', 'writetodisk'];

	/** @return list<string> the form fields that need the grant, for the page to mark */
	public static function fieldNames(): array {
		return array_values(array_unique([...array_merge(...array_values(self::SCALARS)), 'extaddr_advanced', 'ha_servers.advanced', 'custom action', 'custom acl', 'luascript', 'writetodisk']));
	}

	public static function rawFile(array $file): bool {
		return in_array($file['type'] ?? '', self::FILE_TYPES, true);
	}

	private static function rowKey(array $row, array $members): string {
		return implode('|', array_map(static fn(string $member): string => (string)($row[$member] ?? ''), $members));
	}

	/** @return list<string> the raw items of one entry */
	private static function entryItems(string $form, string $scope, array $record): array {
		$items = [];
		foreach (self::SCALARS[$form] ?? [] as $field) {
			if (($record[$field] ?? '') !== '') {
				$items[] = "$form/$scope/$field=" . $record[$field];
			}
		}
		foreach (self::ROWS[$form] ?? [] as $rows => [$fields, $identity]) {
			foreach ($record[$rows] ?? [] as $row) {
				foreach ($fields as $field) {
					if (($row[$field] ?? '') !== '') {
						$items[] = "$form/$scope/{$rows}[" . self::rowKey($row, $identity) . "].$field=" . $row[$field];
					}
				}
			}
		}
		foreach (self::CUSTOM[$form] ?? [] as $rows => $member) {
			foreach ($record[$rows] ?? [] as $row) {
				if (($row[$member] ?? '') === 'custom') {
					$items[] = "$form/$scope/$rows=" . json_encode($row, JSON_THROW_ON_ERROR);
				}
			}
		}
		return $items;
	}

	/**
	 * Every raw item of the saved forms, sorted so that the order of entries does not matter.
	 * @param array{global:array,frontends:list<array>,backends:list<array>,files:list<array>} $data
	 * @return list<string>
	 */
	public static function items(array $data): array {
		$items = self::entryItems('global', 'global', $data['global'] ?? []);
		foreach (['frontends', 'backends'] as $form) {
			foreach ($data[$form] ?? [] as $record) {
				array_push($items, ...self::entryItems($form, (string)($record['name'] ?? ''), $record));
			}
		}
		foreach ($data['files'] ?? [] as $file) {
			if (self::rawFile($file)) {
				$items[] = 'files/' . ($file['name'] ?? '') . '=' . json_encode($file, JSON_THROW_ON_ERROR);
			}
		}
		sort($items, SORT_STRING);
		return $items;
	}

	public static function digest(array $data): string {
		return hash('sha256', json_encode(self::items($data), JSON_THROW_ON_ERROR));
	}

	/** The forms without any raw content. */
	public static function strip(array $data): array {
		$data['global'] = self::stripEntry('global', $data['global'] ?? []);
		foreach (['frontends', 'backends'] as $form) {
			$data[$form] = array_map(static fn(array $record): array => self::stripEntry($form, $record), $data[$form] ?? []);
		}
		$data['files'] = array_values(array_filter($data['files'] ?? [], static fn(array $file): bool => !self::rawFile($file)));
		return $data;
	}

	private static function stripEntry(string $form, array $record): array {
		foreach (self::SCALARS[$form] ?? [] as $field) {
			unset($record[$field]);
		}
		foreach (self::ROWS[$form] ?? [] as $rows => [$fields]) {
			foreach ($record[$rows] ?? [] as $index => $row) {
				$record[$rows][$index] = array_diff_key($row, array_flip($fields));
			}
		}
		foreach (self::CUSTOM[$form] ?? [] as $rows => $member) {
			if (isset($record[$rows])) {
				$record[$rows] = array_values(array_filter($record[$rows], static fn(array $row): bool => ($row[$member] ?? '') !== 'custom'));
				if ($record[$rows] === []) {
					unset($record[$rows]);
				}
			}
		}
		return $record;
	}

	/**
	 * A submitted entry as a caller without the grant may save it: its raw content is the stored content of the entry it replaces. Raw scalars
	 * keep their stored value, raw row members come from the stored row with the same identity (none for a new row) and a custom row stays
	 * only when it is identical to a stored one. Removing raw content is allowed; adding or changing it is not.
	 */
	public static function carry(string $form, array $submitted, array $stored): array {
		$record = self::stripEntry($form, $submitted);
		foreach (self::SCALARS[$form] ?? [] as $field) {
			if (($stored[$field] ?? '') !== '') {
				$record[$field] = $stored[$field];
			}
		}
		foreach (self::ROWS[$form] ?? [] as $rows => [$fields, $identity]) {
			$old = [];
			foreach ($stored[$rows] ?? [] as $row) {
				$old[self::rowKey($row, $identity)] = $row;
			}
			foreach ($record[$rows] ?? [] as $index => $row) {
				foreach ($fields as $field) {
					$value = $old[self::rowKey($row, $identity)][$field] ?? '';
					if ($value !== '') {
						$record[$rows][$index][$field] = $value;
					}
				}
			}
		}
		foreach (self::CUSTOM[$form] ?? [] as $rows => $member) {
			$known = [];
			foreach ($stored[$rows] ?? [] as $row) {
				if (($row[$member] ?? '') === 'custom') {
					$known[json_encode($row, JSON_THROW_ON_ERROR)] = $row;
				}
			}
			foreach ($submitted[$rows] ?? [] as $row) {
				if (($row[$member] ?? '') === 'custom' && isset($known[json_encode($row, JSON_THROW_ON_ERROR)])) {
					$record[$rows][] = $row;
				}
			}
		}
		return $record;
	}

	/** Whether every item of `$after` is also an item of `$before` (content was only removed). */
	public static function onlyRemoved(array $before, array $after): bool {
		$pool = array_count_values(self::items($before));
		foreach (self::items($after) as $item) {
			if (($pool[$item] ?? 0) < 1) {
				return false;
			}
			--$pool[$item];
		}
		return true;
	}
}
