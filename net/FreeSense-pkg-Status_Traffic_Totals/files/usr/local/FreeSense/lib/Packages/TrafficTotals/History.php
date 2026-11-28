<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\TrafficTotals;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;
use Throwable;

final class History {
	public const array PERIODS = ['hour' => ['h', 24], 'day' => ['d', 30], 'month' => ['m', 12], 'top' => ['t', 10]];

	private static function bytes(mixed $value): string {
		// vnStat JSON emits integer bytes. Decimal strings preserve them exactly in the browser.
		if ((!is_int($value) && !is_string($value)) || !preg_match('/\A(?:0|[1-9][0-9]{0,19})\z/', (string)$value)
			|| (strlen((string)$value) === 20 && strcmp((string)$value, '18446744073709551615') > 0)) {
			throw new RuntimeException('Invalid vnStat byte counter.');
		}
		return (string)$value;
	}

	public static function parse(string $json, string $period, array $roles): array {
		if (!isset(self::PERIODS[$period])) {
			throw new RuntimeException('Unsupported vnStat report period.');
		}
		$root = json_decode($json, true, 16, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
		$entries = $root['interfaces'] ?? null;
		if (($root['jsonversion'] ?? null) !== '2' || !is_array($entries) || !array_is_list($entries) || count($entries) > 1024) {
			throw new RuntimeException('Unsupported vnStat JSON report.');
		}
		$devices = array_flip($roles);
		$rows = [];
		foreach ($entries as $entry) {
			$name = $entry['name'] ?? null;
			if (!is_string($name) || !isset($devices[$name])) {
				continue;
			}
			$role = $devices[$name];
			$records = $entry['traffic'][$period] ?? null;
			if (isset($rows[$role]) || !is_array($records) || !array_is_list($records) || count($records) > self::PERIODS[$period][1]) {
				throw new RuntimeException('Invalid vnStat history collection.');
			}
			$rows[$role] = [];
			foreach ($records as $row) {
				$date = $row['date'] ?? [];
				$hour = $period === 'hour' ? ($row['time']['hour'] ?? null) : 0;
				$day = $date['day'] ?? ($period === 'month' ? 1 : null);
				if (!is_int($date['year'] ?? null) || !is_int($date['month'] ?? null) || !is_int($day)
					|| !checkdate($date['month'], $day, $date['year']) || $date['year'] < 1970 || $date['year'] > 9999
					|| !is_int($hour) || $hour < 0 || $hour > 23 || !is_int($row['timestamp'] ?? null) || $row['timestamp'] < 0) {
					throw new RuntimeException('Invalid vnStat reporting interval.');
				}
				$rows[$role][] = ['at' => $row['timestamp'], 'date' => sprintf('%04d-%02d-%02d', $date['year'], $date['month'], $day),
					'hour' => $hour, 'rx' => self::bytes($row['rx'] ?? null), 'tx' => self::bytes($row['tx'] ?? null)];
			}
		}
		return $rows;
	}

	/** The epoch distinguishes the two identical local hour labels at the fall DST change. */
	public static function windows(DateTimeImmutable $now, int $startDay): array {
		$latest = $now->getTimestamp() - 60 * (int)$now->format('i') - (int)$now->format('s');
		$windows = ['hour' => [], 'day' => [], 'month' => []];
		for ($i = 23; $i >= 0; $i--) {
			$at = $latest - 3600 * $i;
			$windows['hour'][] = [$at, $now->setTimestamp($at)->format('Y-m-d H:00')];
		}
		for ($i = 29; $i >= 0; $i--) {
			$date = $now->modify("-$i days")->format('Y-m-d');
			$windows['day'][] = [$date, $date];
		}
		$month = $now->modify('first day of this month');
		if ((int)$now->format('j') < $startDay) {
			$month = $month->modify('-1 month');
		}
		for ($i = 11; $i >= 0; $i--) {
			$date = $month->modify("-$i months")->format('Y-m');
			$windows['month'][] = [$date, $date];
		}
		return $windows;
	}

	public function read(string $generation, array $roles): array {
		$db = new Database($generation);
		if (!is_file($db->slot . '/data/vnstat.db')) {
			return ['state' => 'empty', 'periods' => []];
		}
		try {
			$zone = is_file('/var/db/zoneinfo') ? trim(file_get_contents('/var/db/zoneinfo', length: 128)) : date_default_timezone_get();
			$now = new DateTimeImmutable('now', new DateTimeZone($zone));
			$windows = self::windows($now, $db->billingDay());
			$periods = [];
			foreach (self::PERIODS as $period => [$mode, $limit]) {
				$json = $db->run(Database::QUERY, ['--json', $mode, (string)$limit], 4194304);
				$periods[$period] = self::parse($json, $period, $roles);
			}
			return ['state' => 'available', 'periods' => $periods, 'windows' => $windows];
		} catch (Throwable) {
			return ['state' => 'unavailable', 'periods' => []];
		}
	}
}
