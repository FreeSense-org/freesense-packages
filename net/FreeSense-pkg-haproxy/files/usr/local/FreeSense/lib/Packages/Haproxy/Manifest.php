<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/**
 * The management registrations (`web-packages/*.json`) of the package, derived from {@see Spec} so that the form fields, their limits and the
 * commands cannot drift from what the editor accepts. The shipped files are exactly `Manifest::json($id)`; a test compares them.
 */
final class Manifest {
	private const string PAGE = 'FreeSense\\Packages\\Haproxy\\';

	/** @return array<string,mixed> the command schema of one form field */
	private static function field(array $field, bool $required = false): array {
		$base = ['label' => $field['label'], 'required' => $required];
		return match ($field['type']) {
			'b', 'f' => ['type' => 'boolean'] + $base,
			't' => ['type' => 'string', 'maxBytes' => $field['max']] + $base,
			'n' => ['type' => 'string', 'maxBytes' => 10] + $base,
			'e' => ['type' => 'enum', 'choices' => array_map('strval', array_keys($field['choices']))] + $base,
			'x' => ['type' => 'string', 'maxBytes' => $field['max']] + $base,
			'r' => ['type' => 'string', 'maxBytes' => 128] + $base,
			'rows' => ['type' => 'list', 'maxItems' => $field['max'], 'items' => ['type' => 'record', 'fields' => array_map(static fn(array $member): array => self::field($member), $field['fields'])]]
				+ $base,
		};
	}

	/** @return array<string,mixed> */
	private static function fields(array $fields, bool $nameRequired): array {
		$out = ['revision' => ['type' => 'revision', 'required' => true]];
		foreach ($fields as $name => $field) {
			$out[$name] = self::field($field, $nameRequired && $name === 'name');
		}
		return $out;
	}

	private static function operation(string $path, string $label, array $fields, ?string $confirmation = null): array {
		return ['path' => $path, 'label' => $label, 'encoding' => 'json', 'fields' => $fields] + ($confirmation === null ? [] : ['confirmation' => $confirmation]);
	}

	/** @return array<string,array> */
	private static function formOperations(string $id, array $form): array {
		$suffix = ucfirst($id);
		$path = $id;
		if ($form['kind'] === 'record') {
			return ['save' . $suffix => self::operation($path, 'Save settings', self::fields($form['fields'], false))];
		}
		$item = static fn(bool $required): array => ['revision' => ['type' => 'revision', 'required' => true], 'id' => ['type' => 'integer', 'required' => $required, 'label' => 'Entry', 'min' => 0, 'max' => 1999]];
		$save = self::fields($form['fields'], true);
		$operations = ['save' . $suffix => self::operation($path . '/save', 'Save ' . strtolower($form['item']), ['revision' => $save['revision'], 'id' => $item(false)['id']] + array_diff_key($save, ['revision' => 1]))];
		$operations['remove' . $suffix] = self::operation($path . '/remove', 'Delete ' . strtolower($form['item']), $item(true), 'Delete the selected ' . strtolower($form['item']) . '?');
		if ($id !== 'files') {
			$operations['copy' . $suffix] = self::operation($path . '/copy', 'Copy ' . strtolower($form['item']), $item(true));
			$operations['move' . $suffix] = self::operation($path . '/move', 'Move ' . strtolower($form['item']), $item(true) + ['direction' => ['type' => 'enum', 'required' => true, 'label' => 'Direction', 'choices' => ['up', 'down']]]);
		}
		if ($id === 'frontends') {
			$operations['toggleFrontends'] = self::operation($path . '/toggle', 'Switch frontend on or off', $item(true));
		}
		return $operations;
	}

	/** @return array<string,mixed> the registration of one page */
	public static function build(string $id): array {
		$pages = Spec::pages();
		[$title, $path] = $pages[$id];
		$base = ['id' => $id, 'title' => $title, 'provider' => self::PAGE . match ($id) {
			'haproxy' => 'SettingsPage', 'haproxy-frontends' => 'FrontendsPage', 'haproxy-backends' => 'BackendsPage', 'haproxy-files' => 'FilesPage',
			'haproxy-templates' => 'TemplatesPage', 'haproxy-stats' => 'StatsPage'}, 'pageGrant' => $id === 'haproxy-stats' ? 'page-status-haproxy' : 'page-services-haproxy',
			'area' => $id === 'haproxy-stats' ? 'packages.haproxy-stats' : 'packages.haproxy', 'pagePath' => $path, 'module' => 'haproxy'];
		$tabs = ['haproxy' => ['Settings', 0], 'haproxy-frontends' => ['Frontend', 1], 'haproxy-backends' => ['Backend', 2], 'haproxy-files' => ['Files', 3],
			'haproxy-templates' => ['Templates', 4], 'haproxy-stats' => ['Stats', 5]];
		$operations = [];
		foreach (Spec::pageForms($id) as $formId => $form) {
			$operations += self::formOperations($formId, $form);
		}
		$apply = self::operation('apply', 'Apply saved settings', ['revision' => ['type' => 'revision', 'required' => true]]);
		if ($id === 'haproxy') {
			$operations['apply'] = $apply;
			$operations['confirmAdvanced'] = self::operation('confirm-advanced', 'Confirm advanced content', ['revision' => ['type' => 'revision', 'required' => true]],
				'Confirm the raw directives and Lua scripts as they are saved? HAProxy runs them as root.');
			$operations['restart'] = self::operation('restart', 'Force service restart', ['revision' => ['type' => 'revision', 'required' => true]], 'Restart HAProxy and forget the saved server states?');
			$base += ['menu' => 'Services', 'menuTitle' => 'HAProxy', 'menuGroup' => 'proxy'];
		} elseif (in_array($id, ['haproxy-frontends', 'haproxy-backends', 'haproxy-files'], true)) {
			$operations['apply'] = $apply;
		} elseif ($id === 'haproxy-templates') {
			$revision = ['type' => 'revision', 'required' => true];
			$operations = [
				'createDomains' => self::operation('create-domains', 'Create configuration', ['revision' => $revision, 'interface' => ['type' => 'string', 'required' => false, 'label' => 'Listen address', 'maxBytes' => 128]]),
				'createStats' => self::operation('create-stats', 'Create configuration', ['revision' => $revision, 'interface' => ['type' => 'string', 'required' => false, 'label' => 'Listen address', 'maxBytes' => 128],
					'port' => ['type' => 'string', 'required' => false, 'label' => 'Port', 'maxBytes' => 5], 'certificate' => ['type' => 'string', 'required' => true, 'label' => 'Certificate', 'maxBytes' => 128]]),
				'createErrorfile' => self::operation('create-errorfile', 'Create configuration', ['revision' => $revision]),
			];
		} else {
			$operations = ['setServer' => self::operation('set-server', 'Change server state', ['backend' => ['type' => 'string', 'required' => true, 'label' => 'Backend', 'maxBytes' => 128],
				'server' => ['type' => 'string', 'required' => true, 'label' => 'Server', 'maxBytes' => 128],
				'action' => ['type' => 'enum', 'required' => true, 'label' => 'Action', 'choices' => ['enable', 'disable']]])];
			$base += ['menu' => 'Status', 'menuTitle' => 'HAProxy Stats', 'menuGroup' => 'traffic', 'queryFields' => [
				'view' => ['type' => 'enum', 'required' => false, 'label' => 'View', 'choices' => ['', 'resolvers', 'table']],
				'table' => ['type' => 'string', 'required' => false, 'label' => 'Stick-table', 'maxBytes' => 128]]];
		}
		if (in_array($id, ['haproxy', 'haproxy-frontends', 'haproxy-backends', 'haproxy-files'], true)) {
			// The forms that save raw directives or Lua are gated by the shared raw-field mechanism (RawGate, grant page-services-haproxy-advanced).
			$base['rawFields'] = Raw::fieldNames();
		}
		return $base + ['tab' => ['group' => 'haproxy', 'label' => $tabs[$id][0], 'order' => $tabs[$id][1]], 'operations' => $operations];
	}

	/** The text of the shipped file of one page. */
	public static function json(string $id): string {
		return json_encode(self::build($id), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
	}
}
