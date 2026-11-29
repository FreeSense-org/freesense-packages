<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\TrafficTotals\History;
use FreeSense\Packages\TrafficTotals\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-Status_Traffic_Totals/files/usr/local/FreeSense/lib/Packages/TrafficTotals';
foreach (['Database','History','Settings'] as $type) {
	require "$lib/$type.php";
}
function checkTotals(bool $result, string $reason): void {
	if (!$result) {
		throw new RuntimeException($reason);
	}
}
function rejectsTotals(Closure $fn, string $type): void {
	try { $fn(); } catch (Throwable $error) {
		if ($error instanceof $type) { return; }
		throw $error;
	}
	throw new RuntimeException('Invalid Traffic Totals input succeeded.');
}
$dir = sys_get_temp_dir() . '/fs-totals-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><descr>Office</descr></lan>'
		. '<wan><enable/><if>em0</if></wan><opt1><disabled/><if>em2</if></opt1></interfaces><other>keep</other></freesense>');
	$page = new Settings($store);
	$first = $page->values();
	$change = fn(string $op, array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute($op, $fields, $doc));
	$fields = array_intersect_key($first, array_flip(['revision','enabled','period','roles','graph','inverse','cumulative','startDay']));
	checkTotals(!$first['enabled'] && $first['history']['state'] === 'empty' && $first['availableRoles'] === ['lan','wan']
		&& $first['roleLabels']['lan'] === 'Office', 'Default expected assigned only.');
	foreach ([['period' => 'five'], ['graph' => 'pie'], ['roles' => ['lan','lan']], ['roles' => ['opt1']], ['startDay' => 29],
		['period' => 'top', 'roles' => ['wan','lan']], ['period' => 'top','roles' => []], ['inverse' => 'true']] as $invalid) {
		rejectsTotals(fn() => $change('save', $invalid + $fields), InvalidField::class);
	}
	$after = $change('save', ['enabled' => true,'period' => 'top','roles' => ['wan'],'startDay' => 28,'graph' => 'stacked'] + $fields);
	checkTotals($after['startDay'] === 28 && str_contains($store->read(), '<other>keep</other>') && $after['revision'] === $page->values()['revision'], 'Saved view round-trip.');
	rejectsTotals(fn() => $change('save', $fields), DomainException::class);
	rejectsTotals(fn() => $change('reset',['revision' => $after['revision'],'confirmation' => '']), InvalidArgumentException::class);
	$reset = $change('reset', ['revision' => $after['revision'], 'confirmation' => 'RESET']);
	checkTotals($reset['generation'] !== $after['generation'] && $reset['graph'] === $after['graph'], 'Reset changed defaults or reused history.');
	rejectsTotals(fn() => $change('reset',['revision' => $after['revision'],'confirmation' => 'RESET']), DomainException::class);
	$old = new DOMDocument();
	$old->loadXML('<freesense><interfaces><lan><enable/><if>em1</if></lan><wan><enable/><if>em0</if></wan></interfaces><installedpackages>'
		. '<traffictotals><config><enabled>1</enabled><timeperiod>month</timeperiod><interfaces>["em0","enc0"]</interfaces><graphtype>bar</graphtype>'
		. '<invert>false</invert><cumulative>true</cumulative><startday>5</startday></config></traffictotals></installedpackages></freesense>');
	$read = Settings::snapshot($old);
	checkTotals($read['enabled'] && $read['period'] === 'month' && $read['roles'] === ['wan'] && $read['graph'] === 'bar' && !$read['inverse']
		&& $read['cumulative'] && $read['startDay'] === 5, '1.2 Traffic Totals defaults are read.');
	$store->update(fn(string $xml): string => str_replace('<if>em0</if>', '<if>em4</if>', $xml));
	rejectsTotals(fn() => $change('save',['revision' => $reset['revision']] + $fields), DomainException::class);
	$json =
		'{"jsonversion":"2","interfaces":[{"name":"em0","traffic":{"hour":[{"timestamp":1795305600,"date":{"year":2026,"month":11,"day":22},"time":{"hour":0},"tx":18446744073709551615,"rx":9007199254740993}]}},{"name":"retired-em2","traffic":{}}]}';
	$history = History::parse($json, 'hour', ['wan'=>'em0','lan'=>'em1']);
	checkTotals(array_keys($history) === ['wan'] && $history['wan'][0]['tx'] === '18446744073709551615'
		&& $history['wan'][0]['rx'] === '9007199254740993','History lost exact bytes or exposed a retired device.');
	$windows = History::windows(new DateTimeImmutable('2026-11-01 14:05:30', new DateTimeZone('America/New_York')), 7);
	checkTotals(count($windows['hour']) === 24 && count(array_unique(array_column($windows['hour'], 0))) === 24
		&& count(array_keys(array_column($windows['hour'], 1), '2026-11-01 01:00', true)) === 2, 'Repeated DST hour disappeared.');
	checkTotals(count($windows['day']) === 30 && count($windows['month']) === 12 && end($windows['day'])[0] === '2026-11-01'
		&& end($windows['month'])[0] === '2026-10', 'Calendar or billing window bounds are incorrect.');
	foreach ([['"hour":0','"hour":24'],['"day":22','"day":31'],['"jsonversion":"2"','"jsonversion":"3"'],['9007199254740993','-1'],
		['18446744073709551615','18446744073709551616']] as [$from,$to]) {
		rejectsTotals(fn() => History::parse(str_replace($from,$to,$json),'hour',['wan'=>'em0']), RuntimeException::class);
	}
	echo "Traffic Totals verified assignments, all settings and bounds, stale writes, confirmed reset, retired-device projection and exact 64-bit counters.\n";
} finally {
	foreach (glob("$dir/*") as $file) { unlink($file); }
	rmdir($dir);
}
