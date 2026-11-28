<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** Decode complete native query rows before publishing observations to the WebUI. */
final class Records {
	public const int MAX_ROWS = 2000;
	public const array FIELDS = ['datetime', 'age', 'hostname', 'ipAddress', 'macAddress', 'organization'];

	public static function parse(string $output): array {
		$records = [];
		foreach (explode("\n", $output) as $line) {
			$row = preg_split('/[ \t]+/', trim($line), 7);
			if (count($row) < 6 || strlen($line) > 1024 || !TextFormat::PrintableLine->accepts(str_replace("\t", ' ', $line))) {
				continue;
			}
			[$date, $time, $age, $hostname, $ip, $mac] = $row;
			if (!TextFormat::Mac->accepts($mac)) {
				continue;
			}
			$address = IpLiteral::parse($ip);
			if ($address === null || $address->prefix !== null) {
				continue;
			}
			$records[] = [
				'datetime' => $date . ' ' . $time, 'age' => $age, 'hostname' => $hostname,
				'ipAddress' => $address->selector(), 'macAddress' => strtolower($mac), 'organization' => $row[6] ?? '',
			];
			if (count($records) > self::MAX_ROWS) {
				array_pop($records);
				return ['records' => $records, 'truncated' => true];
			}
		}
		return ['records' => $records, 'truncated' => false];
	}

	public static function search(array $records, string $field, string $mode, string $term): array {
		if (($field !== 'any' && !in_array($field, self::FIELDS, true)) || !in_array($mode, ['text', 'regex'], true)) {
			throw new InvalidField('search', 'Select a supported search field and mode.');
		}
		if (strlen($term) > 100 || !TextFormat::PrintableLine->accepts($term)) {
			throw new InvalidField('search', 'Enter up to 100 bytes of printable text.');
		}
		if ($term === '') {
			return $records;
		}
		$pattern = null;
		if ($mode === 'regex') {
			// Apply per-match bounds even if an expression contains nested quantifiers.
			$delimiter = "\x1f";
			$pattern = $delimiter . '(*LIMIT_MATCH=2500)(*LIMIT_DEPTH=100)' . $term . $delimiter . 'iu';
			if (@preg_match($pattern, '') === false) {
				throw new InvalidField('search', 'Enter a valid regular expression.');
			}
		}
		$fields = $field === 'any' ? self::FIELDS : [$field];
		return array_values(array_filter($records, static function (array $record) use ($fields, $term, $pattern): bool {
			foreach ($fields as $name) {
				$matches = $pattern === null ? stripos($record[$name], $term) !== false : preg_match($pattern, $record[$name]);
				if ($pattern !== null && $matches === false) {
					throw new InvalidField('search', 'The regular expression exceeded its matching limit.');
				}
				if ($matches) {
					return true;
				}
			}
			return false;
		}));
	}
}
