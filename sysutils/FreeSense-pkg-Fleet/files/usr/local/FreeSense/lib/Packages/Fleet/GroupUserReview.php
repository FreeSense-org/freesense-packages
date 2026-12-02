<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;

/** One desired non-administrator account per firewall group. Each comparison and each apply still targets exactly one enrolled identity. */
final class GroupUserReview {
	private static function roster(array $db, int $group): array {
		$selected = $db['groups'][$group] ?? throw new DomainException('The firewall group no longer exists.');
		$members = []; $identity = [];
		foreach (ControllerGroups::resolve($db,['g:'.$group]) as $id) {
			$node = $db['nodes'][$id];
			$role = $node['role'] ?? 'monitor';
			$identity[] = [$id,$role,$node['fingerprint'] ?? ''];
			if ($role === 'managed') $members[] = $id;
		}
		return ['group'=>$group,'label'=>$selected['name'],'members'=>$members,'skipped'=>count($identity)-count($members),
			'roster'=>hash('sha256',json_encode($identity,JSON_THROW_ON_ERROR))];
	}

	public static function view(array $db, int $group): array {
		$view = self::roster($db,$group);
		$run = $db['userGroupRuns'][$group] ?? null;
		$valid = $run !== null && hash_equals($view['roster'],$run['roster']);
		$view['revision'] = hash('sha256',json_encode([$group,$view['roster'],$run['id'] ?? null],JSON_THROW_ON_ERROR));
		$view['run'] = $valid ? $run['id'] : null;
		$view['desired'] = $run['desired'] ?? null;
		$view['observations'] = $valid ? $run['observations'] : [];
		unset($view['roster']);
		return $view;
	}

	public static function requireCurrent(array $db, int $group, string $run, string $node): void {
		$view = self::view($db,$group);
		if ($view['run'] === null || !hash_equals($view['run'],$run) || !in_array($node,$view['members'],true)) {
			throw new DomainException('The group comparison changed. Review the current members.');
		}
	}

	public static function clear(array &$db,int $group): void {
		foreach ($db['nodes'] as $peer) {
			$pending = $peer['userPending'] ?? [];
			if (($pending['group'] ?? null)===$group && ($pending['until'] ?? 0)>time()) throw new DomainException('An account operation is in progress for this group.');
		}
		foreach ($db['nodes'] as $id=>$peer) {
			if (($peer['userReview']['group'] ?? null)===$group) unset($db['nodes'][$id]['userReview']);
		}
		unset($db['userGroupRuns'][$group]);
	}

	public static function start(array &$db,int $group,string $revision,?array $desired): array {
		$view = self::view($db,$group);
		if (!hash_equals($view['revision'],$revision)) throw new DomainException('The group comparison changed. Review the current members.');
		self::clear($db,$group);
		if ($desired===null) {
			ActivityLog::record($db,'Account comparison cleared',$view['label']);
			return ['cleared'=>true];
		}
		if (!$view['members']) throw new DomainException('The group contains no enrolled managed firewalls.');
		$reserved = array_sum(array_column($db['userGroupRuns'] ?? [],'members'));
		if ($reserved+count($view['members'])>1024) throw new DomainException('Clear an older group comparison before adding more targets.');
		$run = bin2hex(random_bytes(16));
		$db['userGroupRuns'][$group] = ['id'=>$run,'roster'=>self::roster($db,$group)['roster'],'members'=>count($view['members']),
			'desired'=>$desired,'observations'=>[]];
		ActivityLog::record($db,'Account comparison started',$view['label']);
		return ['group'=>$group,'run'=>$run,'members'=>$view['members']];
	}
}
