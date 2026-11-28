<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

/** Apply a single inspection budget across the approved current log and rotated generations. */
final class LogCollection {
	private const int MAX_ARCHIVES = 20;
	private const int MAX_RESPONSE = 262144;
	private const int TIME_NS = 2_000_000_000;

	public static function read(array $set, string $filter, bool $inverse, int $limit): array {
		$deadline = hrtime(true) + self::TIME_NS;
		[$current, $atBoundary] = LogSnapshot::bytes($set['current']);
		$result = LogRows::select($current, $atBoundary, $filter, $inverse, $limit);
		$remaining = LogRows::MAX_INPUT - strlen($current);
		$encodedBytes = strlen(json_encode($result['rows'], JSON_THROW_ON_ERROR));
		foreach ($set['archives'] as $ordinal => $archive) {
			$openRows = $limit - count($result['rows']);
			$stop = match (true) {
				$ordinal >= self::MAX_ARCHIVES => 'archives',
				$remaining === 0 => 'bytes',
				$openRows === 0 => 'rows',
				in_array('response', $result['reasons'], true) => 'response',
				default => null,
			};
			if ($stop !== null) {
				$result['reasons'][] = $stop;
				break;
			}
			[$raw, $atBoundary, $stop] = LogArchive::read($archive, $remaining, $deadline);
			if ($stop !== null) {
				$result['reasons'][] = $stop;
				break;
			}
			$remaining -= strlen($raw);
			$part = LogRows::select($raw, $atBoundary, $filter, $inverse, $openRows);
			$result['partial'] = $result['partial'] || $part['partial'];
			array_push($result['reasons'], ...$part['reasons']);
			foreach ($part['rows'] as $line) {
				$encodedBytes += 1 + strlen(json_encode($line, JSON_THROW_ON_ERROR));
				if ($encodedBytes > self::MAX_RESPONSE) {
					$result['reasons'][] = 'response';
					break 2;
				}
				$result['rows'][] = $line;
			}
		}
		$result['reasons'] = array_values(array_unique($result['reasons']));
		return $result;
	}
}
