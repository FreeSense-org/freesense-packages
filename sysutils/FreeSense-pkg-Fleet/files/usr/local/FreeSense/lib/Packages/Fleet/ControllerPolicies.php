<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\System\Update\{SystemUpdate, UpdateChannel};
use FreeSense\Validation\{InvalidField, TextFormat};

final readonly class ControllerPolicies {
	public function __construct(private ControllerVault $vault) {}

	private static function targets(array $db): array {
		$targets = ['all'=>'All firewalls'];
		foreach ($db['groups'] ?? [] as $group) $targets['g:' . $group['id']] = $group['name'];
		foreach ($db['nodes'] as $node=>$peer) $targets['n:' . $node] = $peer['label'];
		return $targets;
	}

	private static function revision(array $db): string {
		return hash('sha256', json_encode([self::targets($db), array_column($db['groups'] ?? [], 'members','id'),
			$db['policies'] ?? [], $db['policyExceptions'] ?? []], JSON_THROW_ON_ERROR));
	}

	public function view(int $now): array {
		return $this->vault->inspect(static fn(array $db): array => PolicyCompliance::evaluate($db, $now) + [
			'revision'=>self::revision($db), 'targets'=>self::targets($db), 'catalog'=>PolicyCompliance::RULES,
			'policies'=>array_values($db['policies'] ?? []), 'exceptions'=>array_values($db['policyExceptions'] ?? [])
		]);
	}

	private static function rules(array $fields): array {
		$rules = [];
		if ($fields['ssh']) $rules['SEC-001'] = true;
		foreach (['minimum'=>'VER-001', 'pinned'=>'VER-002'] as $field=>$id) {
			$version = trim($fields[$field] ?? '');
			if ($version === '') continue;
			if (!SystemUpdate::versionValid($version)) throw new InvalidField($field, 'Enter a System package version.');
			$rules[$id] = $version;
		}
		if ($fields['channel'] !== 'any') {
			if (UpdateChannel::tryFrom($fields['channel']) === null) throw new InvalidField('channel', 'Choose an update channel.');
			$rules['VER-004'] = $fields['channel'];
		}
		if (isset($fields['days'])) {
			if (!is_int($fields['days']) || $fields['days'] < 1 || $fields['days'] > 3650) throw new InvalidField('days', 'Enter 1 to 3650 days.');
			$rules['OPS-010'] = $fields['days'];
		}
		if (!$rules) throw new InvalidField('ssh', 'Choose at least one audit rule.');
		return $rules;
	}

	public function change(string $operation, array $fields, int $now): void {
		$this->vault->transaction(static function (array &$db) use ($operation, $fields, $now): void {
			if (!hash_equals(self::revision($db), $fields['revision'])) throw new DomainException('The policies or targets changed. Refresh first.');
			if ($operation === 'save') {
				$id = $fields['id'] ?? null;
				if ($id !== null && !isset($db['policies'][$id])) throw new InvalidField('id', 'Choose an existing policy.');
				if ($id === null && count($db['policies'] ?? []) >= 64) throw new DomainException('The controller supports 64 policies.');
				$name = trim($fields['name']);
				if (!ControllerCatalog::label($name)) throw new InvalidField('name', 'Choose a printable policy name.');
				$description = trim($fields['description'] ?? '');
				if (strlen($description) > 200 || !TextFormat::PrintableLine->accepts($description)) throw new InvalidField('description', 'Use up to 200 printable bytes.');
				$targets = $fields['targets'];
				if (!$targets || count($targets) > 256 || !array_is_list($targets) || array_diff($targets, array_keys(self::targets($db)))
					|| count($targets) !== count(array_unique($targets))) throw new InvalidField('targets', 'Choose existing firewalls or groups.');
				$id ??= bin2hex(random_bytes(16));
				$db['policies'][$id] = ['id'=>$id, 'name'=>$name, 'description'=>$description, 'enabled'=>$fields['enabled'],
					'targets'=>$targets, 'rules'=>self::rules($fields)];
				ActivityLog::record($db, 'Policy saved', $name);
			} elseif ($operation === 'exception') {
				$node = $fields['node'];
				$rule = $fields['rule'];
				if (!isset($db['nodes'][$node])) throw new InvalidField('node', 'Choose an enrolled firewall.');
				if (!isset(PolicyCompliance::RULES[$rule])) throw new InvalidField('rule', 'Choose a catalog rule.');
				$reason = trim($fields['reason']);
				if ($reason === '' || strlen($reason) > 200 || !TextFormat::PrintableLine->accepts($reason)) throw new InvalidField('reason', 'Enter a reason of up to 200 printable bytes.');
				$until = $fields['until'];
				$date = \DateTimeImmutable::createFromFormat('!Y-m-d', $until, new \DateTimeZone('UTC'));
				if (!$date || $date->format('Y-m-d') !== $until) throw new InvalidField('until', 'Enter a UTC date as YYYY-MM-DD.');
				$expires = $date->getTimestamp() + 86400;
				if ($expires <= $now || $expires > $now + 3651 * 86400) throw new InvalidField('until', 'Choose a current or future date within ten years.');
				$id = $node . '/' . $rule;
				$entries = $db['policyExceptions'] ?? [];
				if (!isset($entries[$id]) && count($entries) >= 512) {
					$entries = array_filter($entries, static fn(array $entry): bool => $entry['expires'] > $now);
					if (count($entries) >= 512) throw new DomainException('The controller supports 512 active exceptions.');
				}
				$entries[$id] = ['node'=>$node, 'rule'=>$rule, 'reason'=>$reason, 'until'=>$until, 'expires'=>$expires];
				$db['policyExceptions'] = $entries;
				ActivityLog::record($db, 'Policy exception saved', $db['nodes'][$node]['label']);
			} elseif ($operation === 'end') {
				$id = $fields['node'] . '/' . $fields['rule'];
				if (!isset($db['policyExceptions'][$id])) throw new DomainException('The exception no longer exists.');
				unset($db['policyExceptions'][$id]);
				ActivityLog::record($db, 'Policy exception ended', $db['nodes'][$fields['node']]['label'] ?? 'Removed firewall');
			} elseif ($operation === 'delete') {
				$id = $fields['id'];
				if (!isset($db['policies'][$id])) throw new DomainException('The policy no longer exists.');
				ActivityLog::record($db, 'Policy deleted', $db['policies'][$id]['name']);
				unset($db['policies'][$id]);
			} else throw new DomainException('Unknown Fleet policy operation.');
		});
	}
}
