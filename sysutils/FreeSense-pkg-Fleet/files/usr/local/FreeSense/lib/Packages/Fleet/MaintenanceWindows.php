<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Validation\InvalidField;

final readonly class MaintenanceWindows {
	public function __construct(private ControllerVault $vault) {}

	public static function revision(array $db): string {
		return hash('sha256',json_encode($db['windows'] ?? [],JSON_THROW_ON_ERROR));
	}

	/** Durations are elapsed minutes. A window may cross midnight or a daylight-saving transition. */
	public static function closing(array $window, int $now): ?int {
		$length = $window['minutes'] * 60;
		$start = ControllerSchedules::next($now - $length, $window['zone'], $window['days'], $window['clock']);
		return $start <= $now ? $start + $length : null;
	}

	public static function view(array $db, int $now): array {
		$rows = [];
		foreach ($db['windows'] ?? [] as $window) {
			$rows[] = $window + ['closes'=>self::closing($window,$now),
				'next'=>ControllerSchedules::next($now,$window['zone'],$window['days'],$window['clock'])];
		}
		return ['windows'=>$rows, 'windowRevision'=>self::revision($db)];
	}

	public function change(string $operation, array $fields, string $zone, int $now): void {
		$this->vault->transaction(static function (array &$db) use ($operation,$fields,$zone,$now): void {
			if (!hash_equals(self::revision($db),$fields['revision'])) throw new DomainException('The maintenance windows changed. Refresh first.');
			$id = $fields['id'] ?? null;
			if ($id !== null && !isset($db['windows'][$id])) throw new InvalidField('id','Choose an existing maintenance window.');
			foreach ($db['schedules'] ?? [] as $schedule) {
				if ($id !== null && ($schedule['window'] ?? null) === $id && ($operation === 'deleteWindow' || $schedule['running'])) {
					throw new DomainException('The maintenance window is in use. Review its schedules first.');
				}
			}
			if ($operation === 'deleteWindow' && $id !== null) {
				unset($db['windows'][$id]);
				return;
			}
			if ($operation !== 'saveWindow') throw new DomainException('Unknown maintenance window action.');
			$name = trim($fields['name']);
			if (!ControllerCatalog::label($name) || strlen($name) > 40) throw new InvalidField('name','Use a maintenance window name of 1 to 40 bytes.');
			$minutes = $fields['minutes'];
			if (!is_int($minutes) || $minutes < 30 || $minutes > 1440) throw new InvalidField('minutes','Choose 30 to 1440 minutes.');
			ControllerSchedules::next($now,$zone,$fields['days'],$fields['clock']);
			if ($id === null && count($db['windows'] ?? []) >= 32) throw new DomainException('The maintenance window limit is 32.');
			$id ??= bin2hex(random_bytes(16));
			$db['windows'][$id] = ['id'=>$id,'name'=>$name,'zone'=>$zone,'minutes'=>$minutes,'clock'=>$fields['clock'],
				'days'=>array_values(array_intersect(ControllerSchedules::DAYS,$fields['days']))];
		});
	}
}
