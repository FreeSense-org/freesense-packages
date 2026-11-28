<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Produce a new ordered CLI draft while keeping IDs of entries already in the editor. */
if ($argc !== 2 || !in_array($argv[1], ['base', 'ingress', 'full', 'withdraw'], true)) {
	exit(64);
}
$current = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR)['rules'];
$phase = $argv[1];
$rows = [['enabled' => true, 'action' => 'block', 'source' => '192.0.2.250', 'destination' => 'any']];
if ($phase !== 'base') {
	foreach (['lan', 'opt1'] as $role) {
		foreach (['224.0.0.251', 'ff02::fb'] as $group) {
			$base = ['enabled' => true, 'action' => 'pass', 'protocol' => 'udp', 'interface' => $role,
				'destination' => $group, 'destination_port' => 5353];
			if ($group === 'ff02::fb') {
				$base['family'] = 'inet6';
			}
			$in = $base + ['traffic' => 'local-in', 'source' => 'link'];
			if ($role === 'lan') {
				$rows[] = array_replace($in, ['action' => 'block', 'source_port' => 45354]);
			}
			$rows[] = $in;
			if ($phase !== 'ingress' && !($phase === 'withdraw' && $role === 'opt1')) {
				$rows[] = $base + ['traffic' => 'local-out', 'source' => 'interface', 'source_port' => 5353];
			}
		}
	}
}
foreach ($rows as &$row) {
	foreach ($current as $existing) {
		$id = $existing['id'];
		unset($existing['id']);
		ksort($existing);
		ksort($row);
		if ($row === $existing) {
			$row['id'] = $id;
			break;
		}
	}
}
unset($row);
echo json_encode($rows, JSON_THROW_ON_ERROR) . "\n";
