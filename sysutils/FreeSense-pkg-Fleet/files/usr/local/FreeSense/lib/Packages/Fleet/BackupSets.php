<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** A firewall keeps the union of its matching backup sets; unassigned firewalls use the controller default. */
final class BackupSets {
	public static function policy(array $fields): array {
		$policy = [];
		foreach (['last'=>[1,500],'daily'=>[0,366],'weekly'=>[0,260],'monthly'=>[0,120]] as $key=>[$min,$max]) {
			$value = $fields[$key] ?? null;
			if (!is_int($value) || $value < $min || $value > $max) throw new InvalidField($key,'Invalid retention settings.');
			$policy[$key] = $value;
		}
		return $policy;
	}

	public static function targets(array $db): array {
		$rows = [['value'=>'all','label'=>'All firewalls']];
		foreach ($db['groups'] ?? [] as $group) $rows[] = ['value'=>'g:'.$group['id'],'label'=>$group['name']];
		foreach ($db['nodes'] as $id=>$peer) if (($peer['role'] ?? '') === 'managed') $rows[] = ['value'=>'n:'.$id,'label'=>$peer['label']];
		return $rows;
	}

	public static function change(array &$db,string $operation,array $fields): void {
		$id = $fields['set'] ?? null;
		if ($id !== null && !isset($db['backupSets'][$id])) throw new InvalidField('set','Choose an existing backup set.');
		if ($operation === 'deleteSet') {
			if ($id === null) throw new InvalidField('set','Choose an existing backup set.');
			unset($db['backupSets'][$id]);
			return;
		}
		$name = trim($fields['name']);
		if ($name === '' || strlen($name)>60 || !TextFormat::PrintableLine->accepts($name) || strpbrk($name,'<>') !== false) {
			throw new InvalidField('name','Give the set a name of 1 to 60 bytes.');
		}
		foreach ($db['backupSets'] ?? [] as $set) {
			if ($set['id'] !== $id && preg_match('/\A'.preg_quote($name,'/').'\z/iu',$set['name'])) throw new InvalidField('name','A backup set already has this name.');
		}
		if ($id === null && count($db['backupSets'] ?? [])>=128) throw new InvalidField('name','The controller has reached its limit of 128 backup sets.');
		$targets = $fields['targets'];
		if (!array_is_list($targets) || !$targets || count($targets)>256 || count(array_unique($targets))!==count($targets)
			|| array_diff($targets,array_column(self::targets($db),'value')) || (count($targets)>1 && in_array('all',$targets,true))) {
			throw new InvalidField('targets','Choose existing firewalls or groups, or select all firewalls.');
		}
		sort($targets,SORT_STRING);
		$id ??= bin2hex(random_bytes(16));
		$db['backupSets'][$id] = ['id'=>$id,'name'=>$name,'targets'=>$targets,'policy'=>self::policy($fields)];
	}

	public static function prune(array $db,array $rows,int $now): array {
		$rules = [];
		foreach ($db['backupSets'] ?? [] as $set) foreach (ControllerGroups::resolve($db,$set['targets']) as $node) {
			foreach ($set['policy'] as $field=>$value) $rules[$node][$field] = max($rules[$node][$field] ?? 0,$value);
		}
		$byNode = $keep = [];
		foreach ($rows as $id=>$row) $byNode[$row['node']][$id] = $row;
		foreach ($byNode as $node=>$captures) {
			if (!isset($db['nodes'][$node])) $keep += $captures;
			else $keep += BackupArchive::retained($captures,$rules[$node] ?? $db['backupPolicy'] ?? BackupArchive::DEFAULTS,$now);
		}
		return array_intersect_key($rows,$keep);
	}
}
