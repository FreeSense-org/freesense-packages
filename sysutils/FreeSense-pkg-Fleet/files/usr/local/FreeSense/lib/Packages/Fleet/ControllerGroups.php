<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** Controller-local targeting. Call resolve() under the vault lock when creating work for a snapshot of the inventory. */
final readonly class ControllerGroups {
	public function __construct(private ControllerVault $vault) {}

	/** @param list<string> $targets Combined group/node selections are a union. */
	public static function resolve(array $db, array $targets): array {
		$selected = [];
		foreach ($targets as $target) {
			if ($target === 'all') {
				$selected += array_fill_keys(array_keys($db['nodes']), true);
			} elseif (is_string($target) && preg_match('/\Ag:([1-9][0-9]{0,9})\z/', $target, $match) && isset($db['groups'][$match[1]])) {
				foreach ($db['groups'][$match[1]]['members'] as $node) {
					if (isset($db['nodes'][$node])) $selected[$node] = true;
				}
			} elseif (is_string($target) && str_starts_with($target, 'n:') && isset($db['nodes'][substr($target, 2)])) {
				$selected[substr($target, 2)] = true;
			} else {
				throw new InvalidField('target', 'Choose an existing firewall or group.');
			}
		}
		ksort($selected, SORT_STRING);
		return array_keys($selected);
	}

	private static function inventory(array $db): array {
		$groups = array_values($db['groups'] ?? []);
		usort($groups, static fn(array $a, array $b): int => strnatcasecmp($a['name'], $b['name']) ?: ($a['id'] <=> $b['id']));
		$nodes = [];
		foreach ($db['nodes'] as $node) {
			$nodes[] = ['node' => $node['node'], 'label' => $node['label'], 'hostname' => $node['hostname']];
		}
		$public = ['groups' => $groups, 'nodes' => $nodes];
		return $public + ['revision' => hash('sha256', json_encode($public, JSON_THROW_ON_ERROR))];
	}

	public function view(string $target = 'all'): array {
		return $this->vault->inspect(static fn(array $db): array => self::inventory($db) + ['members' => self::resolve($db, [$target])]);
	}

	public function change(string $operation, array $fields): void {
		$this->vault->transaction(static function (array &$db) use ($operation, $fields): void {
			if (!hash_equals(self::inventory($db)['revision'], $fields['revision'])) {
				throw new DomainException('The groups or enrolled firewalls changed. Refresh before saving.');
			}
			$id = $fields['id'] ?? null;
			if ($id !== null && !isset($db['groups'][$id])) throw new InvalidField('id', 'The selected group no longer exists.');
			if ($operation === 'delete') {
				if ($id === null) throw new InvalidField('id', 'Choose a group to delete.');
				foreach (array_merge($db['dnsTemplates'] ?? [],$db['timeTemplates'] ?? []) as $template) {
					if (in_array('g:'.$id, $template['targets'], true)) throw new DomainException('A settings template targets this group. Change its targets before deleting it.');
				}
				foreach ($db['backupSets'] ?? [] as $set) {
					if (in_array('g:'.$id,$set['targets'],true)) throw new DomainException('Change the backup sets targeting this group before deleting it.');
				}
				foreach ($db['schedules'] ?? [] as $schedule) {
					if ($schedule['target'] === 'g:'.$id) throw new DomainException('Change the schedules targeting this group before deleting it.');
				}
				foreach ($db['policies'] ?? [] as $policy) {
					if (in_array('g:'.$id, $policy['targets'], true)) throw new DomainException('Change the policies targeting this group before deleting it.');
				}
				ActivityLog::record($db, 'Group deleted', $db['groups'][$id]['name']);
				if (isset($db['userGroupRuns'][$id])) GroupUserReview::clear($db,$id);
				unset($db['groups'][$id]);
				return;
			}
			if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Fleet group operation.');
			$name = trim($fields['name']);
			$description = trim($fields['description'] ?? '');
			if (preg_match('/\A[^<>]{1,40}\z/u', $name) !== 1 || !TextFormat::PrintableLine->accepts($name) || strcasecmp($name, 'All firewalls') === 0) {
				throw new InvalidField('name', 'Choose a name of 1 to 40 characters. All firewalls is reserved.');
			}
			foreach ($db['groups'] ?? [] as $group) {
				if ($group['id'] !== $id && preg_match('/\A'.preg_quote($group['name'], '/').'\z/iu', $name) === 1) {
					throw new InvalidField('name', 'A firewall group already has this name.');
				}
			}
			if (preg_match('/\A.{0,200}\z/u', $description) !== 1 || !TextFormat::PrintableLine->accepts($description)) {
				throw new InvalidField('description', 'Use up to 200 printable characters.');
			}
			if (!in_array($fields['color'], ['1','2','3','4','5','6','7','8'], true)) throw new InvalidField('color', 'Choose one of the eight group colours.');
			$members = $fields['members'];
			foreach ($members as $node) {
				if (!is_string($node) || !isset($db['nodes'][$node])) throw new InvalidField('members', 'Choose enrolled firewalls only.');
			}
			if (!array_is_list($members) || count($members) !== count(array_unique($members))) throw new InvalidField('members', 'Choose each firewall once.');
			sort($members, SORT_STRING);
			if ($id === null) {
				if (count($db['groups'] ?? []) >= 256) throw new DomainException('The Fleet controller holds at most 256 groups.');
				$id = $db['nextGroup'] ?? 1;
				$db['nextGroup'] = $id + 1;
			}
			if (isset($db['userGroupRuns'][$id]) && $db['groups'][$id]['members'] !== $members) GroupUserReview::clear($db,$id);
			$db['groups'][$id] = ['id' => $id, 'name' => $name, 'description' => $description, 'color' => $fields['color'], 'members' => $members];
			ActivityLog::record($db, isset($fields['id']) ? 'Group changed' : 'Group created', $name);
		});
	}
}
