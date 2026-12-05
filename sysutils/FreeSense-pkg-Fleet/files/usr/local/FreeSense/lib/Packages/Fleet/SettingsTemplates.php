<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Validation\InvalidField;

/** Each managed firewall may have one effective template per settings domain. */
final readonly class SettingsTemplates {
	public function __construct(private ControllerVault $vault, private TemplateDomain $domain = TemplateDomain::Dns) {}

	/** @return array<string,list<string>> */
	public static function assignments(array $db, TemplateDomain $domain = TemplateDomain::Dns): array {
		$matching = [];
		foreach ($db[$domain->value.'Templates'] ?? [] as $template) {
			foreach (ControllerGroups::resolve($db, $template['targets']) as $node) $matching[$node][] = $template['id'];
		}
		return $matching;
	}

	public static function revision(array $db, TemplateDomain $domain = TemplateDomain::Dns): string {
		$nodes = [];
		foreach ($db['nodes'] as $node) $nodes[$node['node']] = $node['role'] ?? 'monitor';
		return hash('sha256', json_encode([$db[$domain->value.'Templates'] ?? [], $db['groups'] ?? [], $nodes], JSON_THROW_ON_ERROR));
	}

	public function view(): array {
		return $this->vault->inspect(function (array $db): array {
			$templates = array_values($db[$this->domain->value.'Templates'] ?? []);
			if (($secret = $this->domain->secret()) !== null) {
				// The secret is write-only: the page learns only whether one is stored.
				$templates = array_map(static fn(array $t): array => ['has'.$secret => ($t[$secret] ?? '') !== ''] + array_diff_key($t, [$secret => true]), $templates);
			}
			$targets = [['value' => 'all', 'label' => 'All firewalls']];
			foreach ($db['groups'] ?? [] as $group) $targets[] = ['value' => 'g:'.$group['id'], 'label' => $group['name']];
			$nodes = [];
			$assignments = self::assignments($db,$this->domain);
			foreach ($db['nodes'] as $id => $node) {
				if (($node['role'] ?? 'monitor') !== 'managed') continue;
				$targets[] = ['value' => 'n:'.$id, 'label' => $node['label']];
				$assignment = $assignments[$id] ?? [];
				$last = $db[$this->domain->value.'Sync'][$id] ?? null;
				$claims = [];
				foreach ($db[$this->domain->value.'Claims'] ?? [] as $templateId => $holders) if (isset($holders[$id])) $claims[] = $templateId;
				$preview = $last['preview'] ?? null;
				if ($preview !== null && ($preview['expires'] < time() || $assignment !== [$last['template']]
					|| !hash_equals($preview['binding'], SettingsTemplateSync::binding($db, $node, $db[$this->domain->value.'Templates'][$assignment[0]])))) $preview = null;
				if ($preview !== null) unset($preview['binding']);
				$nodes[] = ['node' => $id, 'label' => $node['label'], 'templates' => $assignment, 'claims' => $claims, 'preview' => $preview,
					'result' => $last['result'] ?? null, 'lastTemplate' => $last['template'] ?? null, 'at' => $last['at'] ?? null];
			}
			return ['templates' => $templates, 'targets' => $targets, 'nodes' => $nodes, 'revision' => self::revision($db,$this->domain)];
		});
	}

	public function delete(string $template, string $revision): void {
		$this->vault->transaction(function (array &$db) use ($template, $revision): void {
			if (!hash_equals(self::revision($db,$this->domain), $revision)) throw new DomainException('The templates or targets changed. Refresh first.');
			if (!isset($db[$this->domain->value.'Templates'][$template])) throw new InvalidField('template', 'Choose an existing template.');
			if (!empty($db[$this->domain->value.'Claims'][$template])) throw new DomainException('Release template ownership on each affected firewall, then preview again before deleting the template.');
			ActivityLog::record($db, $this->domain->label().' template deleted', $db[$this->domain->value.'Templates'][$template]['name']);
			unset($db[$this->domain->value.'Templates'][$template], $db[$this->domain->value.'Claims'][$template]);
		});
	}

	public function save(array $fields): void {
		$this->vault->transaction(function (array &$db) use ($fields): void {
			if (!hash_equals(self::revision($db,$this->domain), $fields['revision'])) throw new DomainException('The templates or targets changed. Refresh first.');
			$id = $fields['template'] ?? null;
			if ($id !== null && !isset($db[$this->domain->value.'Templates'][$id])) throw new InvalidField('template', 'Choose an existing template.');
			if ($id === null && count($db[$this->domain->value.'Templates'] ?? []) >= 128) throw new DomainException('The template limit has been reached.');
			$name = trim($fields['name']);
			if (!ControllerCatalog::label($name)) throw new InvalidField('name', 'Choose a printable template name of up to 80 bytes.');
			foreach ($db[$this->domain->value.'Templates'] ?? [] as $existing) {
				if ($existing['id'] !== $id && preg_match('/\A'.preg_quote($existing['name'], '/').'\z/iu', $name)) throw new InvalidField('name', 'Choose a unique template name.');
			}
			$targets = $fields['targets'];
			try { ControllerGroups::resolve($db, $targets); } catch (InvalidField) { throw new InvalidField('targets', 'Choose existing firewalls or groups.'); }
			if (in_array('all', $targets, true)) $targets = ['all'];
			foreach ($targets as $target) {
				if (str_starts_with($target, 'n:') && ($db['nodes'][substr($target, 2)]['role'] ?? 'monitor') !== 'managed') {
					throw new InvalidField('targets', 'A template requires a managed firewall.');
				}
			}
			sort($targets, SORT_STRING);
			$id ??= bin2hex(random_bytes(16));
			$secret = $this->domain->secret();
			// An empty secret on a change keeps the stored one.
			if ($secret !== null && ($fields[$secret] ?? '') === '') $fields[$secret] = $db[$this->domain->value.'Templates'][$id][$secret] ?? '';
			$values = $this->domain->fields($fields);
			if ($this->domain === TemplateDomain::Snmp && $values['enable'] && $values['rocommunity'] === '') throw new InvalidField('rocommunity', 'Enabled SNMP needs a read community.');
			$db[$this->domain->value.'Templates'][$id] = ['id' => $id, 'name' => $name, 'targets' => $targets] + $values;
			foreach (self::assignments($db,$this->domain) as $node => $matches) {
				if (in_array($id, $matches, true) && ($db['nodes'][$node]['role'] ?? 'monitor') === 'managed' && count($matches) > 1) {
					throw new InvalidField('targets', 'A managed firewall is already targeted by another template of this type.');
				}
			}
			ActivityLog::record($db, isset($fields['template']) ? $this->domain->label().' template changed' : $this->domain->label().' template created', $name);
		});
	}
}
