<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use InvalidArgumentException;

/** Project a verified file suffix to newest-first viewer rows. */
final class LogRows {
	public const int MAX_INPUT = 1048576;
	private const int MAX_LINE = 8192;
	private const int MAX_RESPONSE = 262144;

	public static function select(string $suffix, bool $startsAtBoundary, string $filter, bool $inverse, int $limit): array {
		if (strlen($suffix) > self::MAX_INPUT || strlen($filter) > 128 || $limit < 1 || $limit > 500
			|| preg_match('/[\x00-\x1f\x7f]/', $filter) || ($inverse && $filter === '')) {
			throw new InvalidArgumentException('Invalid log viewer bounds or filter.');
		}
		$lines = explode("\n", $suffix);
		$last = array_pop($lines);
		$partial = !$startsAtBoundary || $last !== '';
		if (!$startsAtBoundary) array_shift($lines);
		$rows = [];
		$remaining = self::MAX_RESPONSE;
		$reasons = [];
		for ($index = count($lines) - 1; $index >= 0; --$index) {
			$line = rtrim($lines[$index], "\r");
			if ($line === '') continue;
			if (strlen($line) > self::MAX_LINE) {
				$reasons['line_size'] = true;
				continue;
			}
			// Keep only printable text and tabs. The viewer renders lines as text.
			$line = preg_replace('/[\x00-\x08\x0a-\x1f\x7f]/', '', $line);
			$encoded = json_encode($line, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
			$line = json_decode($encoded, flags: JSON_THROW_ON_ERROR);
			if ($filter !== '' && (stripos($line, $filter) !== false) === $inverse) continue;
			if (count($rows) === $limit || strlen($encoded) + 1 > $remaining) {
				$reasons[count($rows) === $limit ? 'rows' : 'response'] = true;
				break;
			}
			$remaining -= strlen($encoded) + 1;
			$rows[] = $line;
		}
		return ['rows' => $rows, 'partial' => $partial, 'reasons' => array_keys($reasons)];
	}
}
