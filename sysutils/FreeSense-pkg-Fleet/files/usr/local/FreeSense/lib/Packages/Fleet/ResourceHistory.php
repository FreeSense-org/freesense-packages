<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

/** One authenticated resource sample per half-hour, with no interpolation across an outage. */
final class ResourceHistory {
	private const int INTERVAL = 1800;
	private const int COUNT = 48;

	public static function observe(array &$node, ?array $health, int $now): void {
		$last = intdiv($now,self::INTERVAL);
		$first = $last - self::COUNT + 1;
		$node['resources'] = array_filter($node['resources'] ?? [], static fn(int $bucket): bool => $bucket >= $first && $bucket <= $last, ARRAY_FILTER_USE_KEY);
		if ($health === null || ($health['load'] === null && $health['memory'] === null && $health['disk'] === null)) return;
		$bucket = intdiv($health['at'],self::INTERVAL);
		if ($bucket < $first || $bucket > $last || ($node['resources'][$bucket][0] ?? 0) >= $health['at']) return;
		$node['resources'][$bucket] = [$health['at'],$health['load'],$health['memory'],$health['disk']];
	}

	public static function listing(array $node, int $now): array {
		$rows = [];
		$last = intdiv($now,self::INTERVAL);
		foreach ($node['resources'] ?? [] as $bucket=>$sample) {
			if ($bucket <= $last - self::COUNT || $bucket > $last) continue;
			[$time,$load,$memory,$disk] = $sample;
			$rows[$bucket] = ['time'=>$time,'load'=>$load,'memory'=>$memory,'disk'=>$disk];
		}
		krsort($rows,SORT_NUMERIC);
		return array_values($rows);
	}
}
