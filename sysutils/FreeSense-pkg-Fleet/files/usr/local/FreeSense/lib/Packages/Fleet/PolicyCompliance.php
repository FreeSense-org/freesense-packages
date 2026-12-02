<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\NodeUpdateInventory;
use FreeSense\System\Update\SystemUpdate;

/** Evaluate a controller snapshot without contacting the node or changing its settings. */
final class PolicyCompliance {
	public const array RULES = [
		'SEC-001'=>'SSH by key only', 'VER-001'=>'Minimum version', 'VER-002'=>'Pinned version',
		'VER-004'=>'Update channel', 'OPS-010'=>'Recent backup'
	];

	public static function evaluate(array $db, int $now): array {
		$effective = [];
		foreach ($db['policies'] ?? [] as $policy) {
			if (!$policy['enabled']) continue;
			foreach ($policy['targets'] as $target) {
				if ((str_starts_with($target, 'g:') && !isset($db['groups'][substr($target, 2)]))
					|| (str_starts_with($target, 'n:') && !isset($db['nodes'][substr($target, 2)]))) continue;
				$rank = $target === 'all' ? 0 : (str_starts_with($target, 'g:') ? 1 : 2);
				foreach (ControllerGroups::resolve($db, [$target]) as $id) {
					foreach ($policy['rules'] as $rule=>$value) {
						$prior = $effective[$id][$rule] ?? null;
						if ($prior === null || $prior['rank'] < $rank) {
							$effective[$id][$rule] = ['rank'=>$rank, 'value'=>$value, 'conflict'=>false];
						} elseif ($prior['rank'] === $rank && $prior['value'] !== $value) {
							$effective[$id][$rule]['conflict'] = true;
						}
					}
				}
			}
		}
		$latest = [];
		foreach ($db['backups'] ?? [] as $archive) {
			$latest[$archive['node']] = max($latest[$archive['node']] ?? 0, $archive['time']);
		}
		$exceptions = [];
		foreach ($db['policyExceptions'] ?? [] as $exception) {
			if ($exception['expires'] > $now) $exceptions[$exception['node']][$exception['rule']] = true;
		}
		$counts = $rows = [];
		$groups = [];
		foreach ($db['groups'] ?? [] as $group) {
			foreach ($group['members'] as $member) $groups[$member][] = 'g:' . $group['id'];
		}
		$totals = ['Fails'=>0, 'Unknown'=>0, 'Compliant'=>0, 'No policy'=>0];
		$pass = $fail = 0;
		foreach ($db['nodes'] as $id=>$node) {
			$checks = $findings = [];
			$sample = NodeUpdateInventory::sample($node['observation']['updates'] ?? [], $now);
			$ssh = $node['observation']['sshKeyOnly'] ?? null;
			$observations = [
				'SEC-001'=>ControllerPolling::management($node, $now) === 'Online' && is_bool($ssh) ? $ssh : null,
				'VER-001'=>$sample['installed'] ?? null, 'VER-002'=>$sample['installed'] ?? null,
				'VER-004'=>$sample['channel'] ?? null, 'OPS-010'=>$latest[$id] ?? null
			];
			foreach ($effective[$id] ?? [] as $rule=>$setting) {
				$actual = $observations[$rule];
				$expected = $setting['value'];
				$match = match (true) {
					$rule === 'OPS-010'=>$actual !== null && $actual <= $now && $now - $actual <= 86400 * $expected,
					$actual === null=>null, $rule === 'VER-001'=>SystemUpdate::compare($actual, $expected) >= 0,
					$rule === 'VER-002'=>SystemUpdate::compare($actual, $expected) === 0, default=>$actual === $expected
				};
				$state = match (true) {
					$setting['conflict']=>'Conflict', $match === null=>'Unknown', $match=>'Pass',
					isset($exceptions[$id][$rule])=>'Exception', default=>'Fails'
				};
				$checks[$rule] = $state;
				$findings[$rule] = ['expected'=>$setting['conflict'] ? null : $expected, 'observed'=>$actual];
				$counts[$rule][$state] = ($counts[$rule][$state] ?? 0) + 1;
				if ($state === 'Pass' || $state === 'Exception') $pass++;
				elseif ($state === 'Fails' || $state === 'Conflict') $fail++;
			}
			$state = match (true) {
				!$checks=>'No policy', in_array('Fails', $checks, true), in_array('Conflict', $checks, true)=>'Fails',
				in_array('Unknown', $checks, true)=>'Unknown', default=>'Compliant'
			};
			$totals[$state]++;
			$rows[] = ['node'=>$id, 'label'=>$node['label'], 'checks'=>$checks, 'findings'=>$findings, 'state'=>$state, 'groups'=>$groups[$id] ?? []];
		}
		return ['nodes'=>$rows, 'ruleCounts'=>$counts, 'totals'=>$totals, 'percentage'=>$pass + $fail ? intdiv(100 * $pass, $pass + $fail) : null];
	}
}
