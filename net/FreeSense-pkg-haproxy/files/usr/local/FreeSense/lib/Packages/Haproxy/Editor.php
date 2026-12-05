<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/**
 * Validates and stores submitted forms in the element layout of the pinned Development 1.2 package. A list entry is addressed by its
 * position (`id`). Renaming a backend, a frontend or a file updates the entries that refer to it; deleting one that is still used is refused.
 */
final class Editor {
	private const int MAX_ENTRIES = 2000;
	private const int MAX_ROWS = 500;
	private const int MAX_TEXT = 262144;

	/** Normalize one submitted record to stored text; every problem is reported on the field that caused it. */
	public static function normalize(array $fields, array $input, Context $context, string $prefix = ''): array {
		$out = [];
		foreach ($fields as $name => $spec) {
			$value = $input[$name] ?? null;
			if ($spec['type'] === 'rows') {
				$rows = [];
				if ($value !== null && (!is_array($value) || !array_is_list($value) || count($value) > min(self::MAX_ROWS, $spec['max'] ?? self::MAX_ROWS))) {
					throw new InvalidField($prefix . $name, 'Enter the rows as a list.');
				}
				foreach ($value ?? [] as $index => $row) {
					if (!is_array($row)) {
						throw new InvalidField($prefix . $name, 'Enter each row as a record.');
					}
					$clean = self::normalize($spec['fields'], $row, $context, $name . ' ' . ($index + 1) . ' · ');
					if ($clean !== []) {
						$rows[] = $clean;
					}
				}
				if ($rows !== []) {
					$out[$name] = $rows;
				}
				continue;
			}
			$field = $prefix . $name;
			if ($spec['type'] === 'b' || $spec['type'] === 'f') {
				if ($value === true || $value === 'yes' || $value === 'on') {
					$out[$name] = 'yes';
				}
				continue;
			}
			if ($value === null || $value === '') {
				continue;
			}
			if (!is_string($value)) {
				throw new InvalidField($field, 'Enter text.');
			}
			if ($spec['type'] !== 'x') {
				$value = trim($value);
				if ($value === '') {
					continue;
				}
			}
			$problem = match ($spec['type']) {
				't' => strlen($value) > $spec['max'] ? 'Enter at most ' . $spec['max'] . ' characters.' : Rules::check($spec['rule'], $value),
				'n' => preg_match('/\A[0-9]{1,10}\z/', $value) !== 1 || (int)$value < $spec['min'] || (int)$value > $spec['top']
					? 'Enter a number from ' . $spec['min'] . ' to ' . $spec['top'] . '.' : null,
				'e' => array_key_exists($value, $spec['choices']) ? null : 'Select a listed value.',
				'r' => self::reference($spec['kind'], $value, $context),
				'x' => strlen($value) > ($spec['max'] ?? self::MAX_TEXT) || str_contains($value, "\0") ? 'The text is too long or not text.'
					: (($spec['single'] ?? false) && preg_match('/[\r\n]/', $value) === 1 ? 'Enter one line of text.' : null),
			};
			if ($problem !== null) {
				throw new InvalidField($field, $problem);
			}
			$out[$name] = $spec['type'] === 'x' ? str_replace("\r", '', $value) : $value;
		}
		return $out;
	}

	private static function reference(string $kind, string $value, Context $context): ?string {
		return in_array($value, $context->choices($kind), true) ? null : 'Select an existing entry.';
	}

	// -- cross-field rules ----------------------------------------------------------------------------------------------------------------

	private static function checkPorts(string $text, string $field): void {
		foreach (explode(',', $text) as $port) {
			$port = trim($port);
			if ($port !== '' && !Rules::portOrAlias($port)) {
				throw new InvalidField($field, "The value '" . $port . "' is not a number or alias thereof.");
			}
		}
	}

	private static function checkAcls(array $rows, string $field, Context $context): void {
		foreach ($rows as $row) {
			$name = (string)($row['name'] ?? '');
			$definition = Catalog::acls()[$row['expression'] ?? ''] ?? null;
			if ($definition === null) {
				throw new InvalidField($field, 'Select a listed value.');
			}
			if (strlen($name) < 2) {
				throw new InvalidField($field, "The acl field 'Name' is required with at least 2 characters.");
			}
			if (preg_match('/\A[A-Za-z0-9._-]+\z/', $name) !== 1) {
				throw new InvalidField($field, "The acl field 'Name' with value '" . $name . "' contains invalid characters.");
			}
			if (empty($definition['none']) && ($row['value'] ?? '') === '') {
				throw new InvalidField($field, "The acl field 'Value' for acl '" . $name . "' is required.");
			}
			foreach ($definition['fields'] ?? [] as $index => $parameter) {
				$value = (string)($row['p' . ($index + 1)] ?? '');
				if ($parameter[2] === 'backend' && !in_array($value, $context->backends, true)) {
					throw new InvalidField($field, 'Select an existing backend.');
				}
			}
		}
	}

	private static function checkActions(array $rows, string $field, Context $context): void {
		foreach ($rows as $row) {
			$definition = Catalog::actions()[$row['action'] ?? ''] ?? null;
			if ($definition === null) {
				throw new InvalidField($field, 'Select a listed value.');
			}
			foreach ($definition['fields'] as $index => $parameter) {
				$value = (string)($row['p' . ($index + 1)] ?? '');
				if ($parameter[2] === 'backend' && !in_array($value, $context->backends, true)) {
					throw new InvalidField($field, 'Select an existing backend.');
				}
				if ($row['action'] === 'custom' && $value === '') {
					throw new InvalidField($field, 'Enter the custom action.');
				}
			}
		}
	}

	private static function checkFrontend(array $record, array $entries, ?int $position, Context $context): void {
		if (!isset($record['name']) || strlen($record['name']) < 1) {
			throw new InvalidField('name', 'Enter a value.');
		}
		foreach ($entries as $index => $other) {
			if ($index !== $position && ($other['name'] ?? null) === $record['name']) {
				throw new InvalidField('name', 'This frontend name has already been used. Frontend names must be unique.');
			}
		}
		$secondary = ($record['secondary'] ?? '') === 'yes';
		if ($secondary) {
			if (($record['primary_frontend'] ?? '') === '' || $record['primary_frontend'] === $record['name']) {
				throw new InvalidField('primary_frontend', 'Select the primary frontend this frontend shares an address with.');
			}
		} else {
			if (!isset($record['type'])) {
				throw new InvalidField('type', 'Select a listed value.');
			}
			foreach ($record['a_extaddr'] ?? [] as $row) {
				self::checkPorts((string)($row['extaddr_port'] ?? ''), 'a_extaddr');
				if (($row['extaddr'] ?? '') === 'custom') {
					$custom = (string)($row['extaddr_custom'] ?? '');
					$items = preg_split('/\s+/', trim($custom)) ?: [];
					if ($custom === '' || array_any($items, static fn(string $item): bool => !Rules::ip($item) && !isset($context->aliases[$item]))) {
						throw new InvalidField('a_extaddr', "The external address '" . $custom . "' is not a valid source IP address or alias.");
					}
				}
			}
		}
		self::checkAcls($record['ha_acls'] ?? [], 'ha_acls', $context);
		self::checkActions($record['a_actionitems'] ?? [], 'a_actionitems', $context);
		$encrypted = $secondary ? ($record['ssloffload'] ?? '') === 'yes' : array_any($record['a_extaddr'] ?? [], static fn(array $row): bool => ($row['extaddr_ssl'] ?? '') === 'yes');
		if ($encrypted && !isset($record['ssloffloadcert'])) {
			throw new InvalidField('ssloffloadcert', 'Select a certificate.');
		}
	}

	private static function checkBackend(array $record, array $entries, ?int $position, Context $context): void {
		if (!isset($record['name']) || strlen($record['name']) < 1) {
			throw new InvalidField('name', 'Enter a value.');
		}
		foreach ($entries as $index => $other) {
			if ($index !== $position && ($other['name'] ?? null) === $record['name']) {
				throw new InvalidField('name', 'This pool name has already been used. Pool names must be unique.');
			}
		}
		if (($record['stats_enabled'] ?? '') === 'yes') {
			if (!isset($record['stats_uri'])) {
				throw new InvalidField('stats_uri', 'Enter a value.');
			}
			if (isset($record['stats_username'])) {
				foreach (['stats_password', 'stats_realm'] as $required) {
					if (!isset($record[$required])) {
						throw new InvalidField($required, 'Enter a value.');
					}
				}
			}
		}
		foreach ($record['ha_servers'] ?? [] as $server) {
			$name = (string)($server['name'] ?? '');
			if (strlen($name) < 2) {
				throw new InvalidField('ha_servers', "The field 'Name' is required (and must be at least 2 characters).");
			}
			if (preg_match('/\A[A-Za-z0-9._-]+\z/', $name) !== 1) {
				throw new InvalidField('ha_servers', "The field 'Name' contains invalid characters.");
			}
			$address = (string)($server['address'] ?? '');
			if (($server['forwardto'] ?? '') === '') {
				if (!Rules::serverAddress($address) && !in_array($address, $context->frontends, true)) {
					throw new InvalidField('ha_servers', "The field 'Address' for server '" . $name . "' is not a valid ip address or hostname.");
				}
			} elseif ($address !== '' || isset($server['port'])) {
				throw new InvalidField('ha_servers', "'Address' and 'port' should be empty when a 'Forwardto' frontend is chosen other than 'Address+Port'.");
			}
			if (($server['sslserververify'] ?? '') === 'yes' && ($server['ssl'] ?? '') === 'yes' && !isset($server['ssl_server_ca'])) {
				throw new InvalidField('ha_servers', 'Select the CA that signed the server certificate.');
			}
		}
		self::checkAcls($record['a_acl'] ?? [], 'a_acl', $context);
		self::checkActions($record['a_actionitems'] ?? [], 'a_actionitems', $context);
	}

	private static function checkFile(array $record, array $entries, ?int $position): void {
		if (!isset($record['name'])) {
			throw new InvalidField('name', 'Enter a value.');
		}
		foreach ($entries as $index => $other) {
			if ($index !== $position && ($other['name'] ?? null) === $record['name']) {
				throw new InvalidField('name', 'Duplicate names are not allowed.');
			}
		}
	}

	// -- ids ------------------------------------------------------------------------------------------------------------------------------

	/** @return array<int,true> every numeric id a backend or a server of any backend uses */
	private static function usedIds(DOMDocument $doc): array {
		$used = [];
		foreach (Store::items($doc, 'backends') as $item) {
			$id = trim((string)Store::child($item, 'id')?->textContent);
			if (ctype_digit($id)) {
				$used[(int)$id] = true;
			}
			foreach (Store::children(Store::child($item, 'ha_servers'), 'item') as $server) {
				$id = trim((string)Store::child($server, 'id')?->textContent);
				if (ctype_digit($id)) {
					$used[(int)$id] = true;
				}
			}
		}
		return $used;
	}

	/** The ids of the servers and the backend, as config_id() gave them: a free number from 100 up that stays with its server. */
	private static function withIds(DOMDocument $doc, array $record, ?int $position): array {
		$used = self::usedIds($doc);
		$next = static function () use (&$used): int {
			for ($id = 100;; ++$id) {
				if (!isset($used[$id])) {
					return $used[$id] = $id;
				}
			}
		};
		$known = [];
		if ($position !== null) {
			$old = Store::read($doc, 'backends')[$position] ?? [];
			foreach ($old['ha_servers'] ?? [] as $server) {
				if (isset($server['id'], $server['name'])) {
					$known[$server['name']] = $server['id'];
				}
			}
		}
		foreach ($record['ha_servers'] ?? [] as $index => $server) {
			$record['ha_servers'][$index]['id'] = (string)($known[$server['name'] ?? ''] ?? $next());
		}
		$id = $position === null ? null : Store::extra($doc, 'backends', $position, 'id');
		return [$record, $id !== null && $id !== '' ? $id : (string)$next()];
	}

	// -- references -----------------------------------------------------------------------------------------------------------------------

	/** Every reference to a named object in the saved entries, as `form: field` strings. */
	public static function usage(DOMDocument $doc, string $kind, string $name): array {
		$found = [];
		foreach (Store::read($doc, 'frontends') as $frontend) {
			if ($kind === 'backend') {
				if (($frontend['backend_serverpool'] ?? null) === $name) {
					$found[$frontend['name'] . ' · ' . Spec::forms()['frontends']['fields']['backend_serverpool']['label']] = true;
				}
				foreach ($frontend['a_actionitems'] ?? [] as $action) {
					if (($action['action'] ?? '') === 'use_backend' && ($action['p1'] ?? null) === $name) {
						$found[$frontend['name'] . ' · Actions'] = true;
					}
				}
			}
			if ($kind === 'frontend' && ($frontend['primary_frontend'] ?? null) === $name && ($frontend['secondary'] ?? '') === 'yes') {
				$found[$frontend['name'] . ' · Primary frontend'] = true;
			}
		}
		foreach (Store::read($doc, 'backends') as $backend) {
			if ($kind === 'frontend') {
				foreach ($backend['ha_servers'] ?? [] as $server) {
					if (($server['forwardto'] ?? null) === $name) {
						$found[$backend['name'] . ' · ' . ($server['name'] ?? '')] = true;
					}
				}
			}
			if ($kind === 'file') {
				foreach ($backend['errorfiles'] ?? [] as $row) {
					if (($row['errorfile'] ?? null) === $name) {
						$found[$backend['name'] . ' · Error files'] = true;
					}
				}
			}
		}
		if ($kind === 'file') {
			foreach (Store::read($doc, 'frontends') as $frontend) {
				foreach ($frontend['a_errorfiles'] ?? [] as $row) {
					if (($row['errorfile'] ?? null) === $name) {
						$found[$frontend['name'] . ' · Error files'] = true;
					}
				}
			}
		}
		return array_keys($found);
	}

	/** Make the entries that name `$old` name `$new`. */
	private static function rename(DOMDocument $doc, string $kind, string $old, string $new): void {
		foreach (Store::read($doc, 'frontends') as $index => $frontend) {
			$changed = false;
			if ($kind === 'backend') {
				if (($frontend['backend_serverpool'] ?? null) === $old) {
					$frontend['backend_serverpool'] = $new;
					$changed = true;
				}
				foreach ($frontend['a_actionitems'] ?? [] as $at => $action) {
					if (($action['action'] ?? '') === 'use_backend' && ($action['p1'] ?? null) === $old) {
						$frontend['a_actionitems'][$at]['p1'] = $new;
						$changed = true;
					}
				}
			} elseif ($kind === 'frontend' && ($frontend['primary_frontend'] ?? null) === $old) {
				$frontend['primary_frontend'] = $new;
				$changed = true;
			} elseif ($kind === 'file') {
				foreach ($frontend['a_errorfiles'] ?? [] as $at => $row) {
					if (($row['errorfile'] ?? null) === $old) {
						$frontend['a_errorfiles'][$at]['errorfile'] = $new;
						$changed = true;
					}
				}
			}
			if ($changed) {
				Store::saveItem($doc, 'frontends', $index, $frontend);
			}
		}
		foreach (Store::read($doc, 'backends') as $index => $backend) {
			$changed = false;
			if ($kind === 'frontend') {
				foreach ($backend['ha_servers'] ?? [] as $at => $server) {
					if (($server['forwardto'] ?? null) === $old) {
						$backend['ha_servers'][$at]['forwardto'] = $new;
						$changed = true;
					}
				}
			} elseif ($kind === 'file') {
				foreach ($backend['errorfiles'] ?? [] as $at => $row) {
					if (($row['errorfile'] ?? null) === $old) {
						$backend['errorfiles'][$at]['errorfile'] = $new;
						$changed = true;
					}
				}
			}
			if ($changed) {
				Store::saveItem($doc, 'backends', $index, $backend);
			}
		}
	}

	// -- commands -------------------------------------------------------------------------------------------------------------------------

	/** @param bool $raw whether the caller holds {@see Raw::GRANT}; without it the raw fields keep their stored value */
	public static function saveRecord(DOMDocument $doc, array $input, bool $raw = false): void {
		$form = Spec::forms()['global'];
		$record = self::normalize($form['fields'], $input, Context::fromDocument($doc));
		if (!$raw) {
			$record = Raw::carry('global', $record, Store::read($doc, 'global'));
		}
		foreach (['dns_resolvers', 'email_mailers'] as $list) {
			foreach ($record[$list] ?? [] as $row) {
				if (!isset($row['name'])) {
					throw new InvalidField($list, 'Enter a name for each entry.');
				}
			}
		}
		Store::writeRecord($doc, $record);
	}

	/** @param bool $raw whether the caller holds {@see Raw::GRANT}; without it the raw fields keep their stored value and raw files are refused */
	public static function saveEntry(DOMDocument $doc, string $id, array $input, bool $raw = false): void {
		$form = Spec::forms()[$id];
		$entries = Store::read($doc, $id);
		$position = $input['id'] ?? null;
		unset($input['id']);
		if ($position !== null && (!is_int($position) || $position < 0 || $position >= count($entries))) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		if ($position === null && count($entries) >= self::MAX_ENTRIES) {
			throw new InvalidField('id', 'Too many entries.');
		}
		$context = Context::fromDocument($doc);
		$record = self::normalize($form['fields'], $input, $context);
		if (!$raw) {
			if ($id === 'files') {
				if (Raw::rawFile($record) || ($position !== null && Raw::rawFile($entries[$position]))) {
					throw new InvalidField('type', 'Changing a Lua script or a file written to disk needs the HAProxy advanced privilege.');
				}
			} else {
				$record = Raw::carry($id, $record, $position === null ? [] : $entries[$position]);
			}
		}
		match ($id) {
			'frontends' => self::checkFrontend($record, $entries, $position, $context),
			'backends' => self::checkBackend($record, $entries, $position, $context),
			'files' => self::checkFile($record, $entries, $position),
		};
		$old = $position === null ? null : ($entries[$position]['name'] ?? null);
		$extra = [];
		if ($id === 'backends') {
			[$record, $identifier] = self::withIds($doc, $record, $position);
			$extra = ['id' => $identifier];
		}
		if ($id === 'files' && $old !== null && $old !== $record['name']) {
			// An error file keeps working under its new name.
			self::rename($doc, 'file', $old, $record['name']);
		}
		if ($id === 'frontends' && $old !== null && $old !== $record['name']) {
			self::rename($doc, 'frontend', $old, $record['name']);
		}
		if ($id === 'backends' && $old !== null && $old !== $record['name']) {
			self::rename($doc, 'backend', $old, $record['name']);
		}
		Store::saveItem($doc, $id, $position, $record, $extra);
	}

	private static function kind(string $id): string {
		return ['frontends' => 'frontend', 'backends' => 'backend', 'files' => 'file'][$id];
	}

	public static function removeEntry(DOMDocument $doc, string $id, int $position): void {
		$entries = Store::read($doc, $id);
		if (!isset($entries[$position])) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		$users = self::usage($doc, self::kind($id), (string)$entries[$position]['name']);
		if ($users !== []) {
			throw new InvalidField('id', 'It is used by ' . implode(', ', $users) . '.');
		}
		Store::removeItem($doc, $id, $position);
	}

	/** A frontend is switched off or on without opening it, as the pinned list offered. */
	public static function toggleFrontend(DOMDocument $doc, int $position): void {
		$entries = Store::read($doc, 'frontends');
		if (!isset($entries[$position])) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		$entries[$position]['status'] = ($entries[$position]['status'] ?? '') === 'disabled' ? 'active' : 'disabled';
		Store::saveItem($doc, 'frontends', $position, $entries[$position]);
	}

	public static function moveEntry(DOMDocument $doc, string $id, int $position, string $direction): void {
		if (!isset(Store::read($doc, $id)[$position]) || !in_array($direction, ['up', 'down'], true)) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		Store::moveItem($doc, $id, $position, $direction === 'up' ? -1 : 1);
	}

	/** A copy of a frontend or backend under a free name; a copied frontend starts disabled so that it does not take over the address. */
	public static function copyEntry(DOMDocument $doc, string $id, int $position): void {
		$entries = Store::read($doc, $id);
		if (!isset($entries[$position])) {
			throw new InvalidField('id', 'This entry no longer exists.');
		}
		$names = array_column($entries, 'name');
		$record = $entries[$position];
		unset($record['id']);
		for ($number = 1; in_array($name = $record['name'] . '_copy' . ($number > 1 ? (string)$number : ''), $names, true); ++$number) {
			if ($number > 999) {
				throw new InvalidField('id', 'Too many entries.');
			}
		}
		$record['name'] = $name;
		$extra = [];
		if ($id === 'frontends') {
			$record['status'] = 'disabled';
		} else {
			foreach ($record['ha_servers'] ?? [] as $index => $server) {
				unset($record['ha_servers'][$index]['id']);
			}
			[$record, $identifier] = self::withIds($doc, $record, null);
			$extra = ['id' => $identifier];
		}
		Store::saveItem($doc, $id, null, $record, $extra);
	}
}
