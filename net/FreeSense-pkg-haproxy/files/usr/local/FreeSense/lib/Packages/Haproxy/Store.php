<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use DOMElement;

/**
 * Reads and writes the `installedpackages/haproxy` element of the pinned Development 1.2 package: the global settings are children of it,
 * the frontends (`ha_backends`), backends (`ha_pools`) and files are containers of repeated `item` elements, and every nested list
 * is a container of `item` elements again. Values stay text as in 1.2: a checked box is `yes`, a flag is an empty element, a text area is
 * base64. Elements this package does not know (and the numeric server and backend `id`s) survive a save.
 */
final class Store {
	/** Row members kept beside the form fields: the numeric id of a server, which haproxy.cfg uses. */
	private const array EXTRA = ['ha_servers' => ['id']];

	/** Elements of a list entry kept beside its form fields: the numeric id of a backend, which haproxy.cfg uses. */
	private const array ITEM_EXTRA = ['backends' => ['id']];

	public static function root(DOMDocument $doc, bool $create): ?DOMElement {
		$parent = null;
		foreach ($doc->documentElement->childNodes as $node) {
			if ($node instanceof DOMElement && $node->localName === 'installedpackages') {
				$parent = $node;
			}
		}
		if ($parent === null) {
			if (!$create) {
				return null;
			}
			$parent = $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		}
		return self::child($parent, 'haproxy') ?? ($create ? $parent->appendChild($doc->createElement('haproxy')) : null);
	}

	public static function child(?DOMElement $parent, string $name): ?DOMElement {
		foreach ($parent?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->localName === $name) {
				return $node;
			}
		}
		return null;
	}

	/** @return list<DOMElement> */
	public static function children(?DOMElement $parent, string $name): array {
		$found = [];
		foreach ($parent?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->localName === $name) {
				$found[] = $node;
			}
		}
		return $found;
	}

	private static function text(?DOMElement $element): ?string {
		return $element === null ? null : trim($element->textContent);
	}

	/** One value of an element as a form holds it, or null when it is empty or absent. */
	private static function decodeValue(array $field, ?DOMElement $element): ?string {
		$text = self::text($element);
		if ($text === null) {
			return null;
		}
		return match ($field['type']) {
			'f' => 'yes',
			'b' => $text === '' || $text === 'no' || $text === 'off' ? null : 'yes',
			'x' => self::decodeText($text),
			default => $text === '' ? null : $text,
		};
	}

	private static function decodeText(string $text): ?string {
		$decoded = base64_decode($text, true);
		$decoded = $decoded === false ? '' : str_replace("\r", '', $decoded);
		return $decoded === '' ? null : $decoded;
	}

	/** @return array<string,mixed> the form fields of one `item` or of the settings element */
	public static function decode(?DOMElement $element, array $fields, string $container = ''): array {
		$data = [];
		if ($element === null) {
			return $data;
		}
		foreach ($fields as $name => $field) {
			if ($field['type'] === 'rows') {
				$rows = [];
				foreach (self::children(self::child($element, $field['container']), 'item') as $item) {
					$row = self::decodeRow($item, $field, $field['container']);
					if ($row !== []) {
						$rows[] = $row;
					}
				}
				if ($rows !== []) {
					$data[$name] = $rows;
				}
				continue;
			}
			$value = self::decodeValue($field, self::child($element, Spec::xml($name, $field)));
			if ($value !== null) {
				$data[$name] = $value;
			}
		}
		return $data;
	}

	private static function decodeRow(DOMElement $item, array $rows, string $container): array {
		$row = self::decode($item, array_filter($rows['fields'], static fn(array $field, string $name): bool => !($rows['map'] ?? false) || $name !== 'p1' && !preg_match('/\Ap[123]\z/', $name), ARRAY_FILTER_USE_BOTH));
		$map = $rows['map'] ?? null;
		if ($map !== null) {
			$id = self::text(self::child($item, $map === 'acl' ? 'expression' : 'action')) ?? '';
			foreach (self::parameters($map, $id) as $index => $element) {
				$value = self::text(self::child($item, $id . $element));
				if ($value !== null && $value !== '') {
					$row['p' . ($index + 1)] = $value;
				}
			}
		}
		foreach (self::EXTRA[$container] ?? [] as $extra) {
			$value = self::text(self::child($item, $extra));
			if ($value !== null && $value !== '') {
				$row[$extra] = $value;
			}
		}
		return $row;
	}

	/** @return list<string> the field names an ACL expression or action stores (as `<id><field>`) in column order */
	public static function parameters(string $map, string $id): array {
		if ($map === 'acl') {
			return array_map(static fn(array $field): string => $field[0], Catalog::acls()[$id]['fields'] ?? []);
		}
		return array_map(static fn(array $field): string => $field[0], Catalog::actions()[$id]['fields'] ?? []);
	}

	/** @return list<DOMElement> the entries of a list form, in order */
	public static function items(DOMDocument $doc, string $form): array {
		$spec = Spec::forms()[$form];
		return self::children(self::child(self::root($doc, false), $spec['path']), 'item');
	}

	/** @return array<string,mixed>|list<array<string,mixed>> the settings record or the entries of a list form */
	public static function read(DOMDocument $doc, string $form): array {
		$spec = Spec::forms()[$form];
		if ($spec['kind'] === 'record') {
			$data = self::decode(self::root($doc, false), $spec['fields']);
			$config = self::child(self::root($doc, false), 'config');
			// The package system's own switch: `config/0/enable = off` stops the service, as the pinned package wrote it.
			if (self::text(self::child($config, 'enable')) === 'off') {
				unset($data['enable']);
			}
			return $data;
		}
		return array_map(static function (DOMElement $item) use ($spec, $form): array {
			$entry = self::decode($item, $spec['fields']);
			foreach (self::ITEM_EXTRA[$form] ?? [] as $extra) {
				$value = self::text(self::child($item, $extra));
				if ($value !== null && $value !== '') {
					$entry[$extra] = $value;
				}
			}
			return $entry;
		}, self::items($doc, $form));
	}

	private static function append(DOMDocument $doc, DOMElement $parent, string $name, ?string $text): void {
		$element = $parent->appendChild($doc->createElement($name));
		if ($text !== null && $text !== '') {
			$element->appendChild($doc->createTextNode($text));
		}
	}

	/** Write the values of `$data` below `$parent` in the order of the form. */
	public static function encode(DOMDocument $doc, DOMElement $parent, array $fields, array $data, string $container = ''): void {
		foreach ($fields as $name => $field) {
			$xml = Spec::xml($name, $field);
			if ($field['type'] === 'rows') {
				$rows = $data[$name] ?? [];
				if ($rows === []) {
					continue;
				}
				$holder = $parent->appendChild($doc->createElement($field['container']));
				foreach ($rows as $row) {
					self::encodeRow($doc, $holder->appendChild($doc->createElement('item')), $field, $row);
				}
				continue;
			}
			$value = $data[$name] ?? '';
			if (!is_string($value) || $value === '') {
				continue;
			}
			match ($field['type']) {
				'f' => self::append($doc, $parent, $xml, ''),
				'b' => self::append($doc, $parent, $xml, 'yes'),
				'x' => self::append($doc, $parent, $xml, base64_encode($value)),
				default => self::append($doc, $parent, $xml, $value),
			};
		}
	}

	private static function encodeRow(DOMDocument $doc, DOMElement $item, array $rows, array $row): void {
		$map = $rows['map'] ?? null;
		$fields = $rows['fields'];
		if ($map !== null) {
			$fields = array_filter($fields, static fn(string $name): bool => preg_match('/\Ap[123]\z/', $name) !== 1, ARRAY_FILTER_USE_KEY);
		}
		self::encode($doc, $item, $fields, $row);
		if ($map !== null) {
			$id = (string)($row[$map === 'acl' ? 'expression' : 'action'] ?? '');
			foreach (self::parameters($map, $id) as $index => $element) {
				self::append($doc, $item, $id . $element, isset($row['p' . ($index + 1)]) ? (string)$row['p' . ($index + 1)] : null);
			}
		}
		foreach (self::EXTRA[$rows['container']] ?? [] as $extra) {
			if (isset($row[$extra])) {
				self::append($doc, $item, $extra, (string)$row[$extra]);
			}
		}
	}

	/** A new `item` for a list form: elements of other versions or tools in `$old` come first and survive. */
	public static function build(DOMDocument $doc, string $form, array $data, ?DOMElement $old = null): DOMElement {
		$fields = Spec::forms()[$form]['fields'];
		$known = [];
		foreach ($fields as $name => $field) {
			$known[$field['type'] === 'rows' ? $field['container'] : Spec::xml($name, $field)] = true;
		}
		$item = $doc->createElement('item');
		foreach ($old?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && !isset($known[$node->localName])) {
				$item->appendChild($node->cloneNode(true));
			}
		}
		self::encode($doc, $item, $fields, $data);
		return $item;
	}

	public static function container(DOMDocument $doc, string $form, bool $create): ?DOMElement {
		$root = self::root($doc, $create);
		$path = Spec::forms()[$form]['path'];
		return self::child($root, $path) ?? ($create ? $root->appendChild($doc->createElement($path)) : null);
	}

	/** Replace the settings record: only the elements of the form change, `ha_backends`, `ha_pools`, `files` and unknown elements stay. */
	public static function writeRecord(DOMDocument $doc, array $data): void {
		$root = self::root($doc, true);
		$fields = Spec::forms()['global']['fields'];
		foreach ($fields as $name => $field) {
			foreach (self::children($root, $field['type'] === 'rows' ? $field['container'] : Spec::xml($name, $field)) as $old) {
				$root->removeChild($old);
			}
		}
		self::encode($doc, $root, $fields, $data);
		// The package system keeps its own on/off switch beside the settings, as the pinned package did.
		$config = self::child($root, 'config');
		$enabled = isset($data['enable']);
		if (!$enabled) {
			if ($config === null) {
				$config = $root->appendChild($doc->createElement('config'));
			}
			$switch = self::child($config, 'enable') ?? $config->appendChild($doc->createElement('enable'));
			$switch->textContent = 'off';
		} elseif ($config !== null && ($switch = self::child($config, 'enable')) !== null) {
			$config->removeChild($switch);
		}
	}
	/** Replace the entry at `$position` of a list form, or append a new entry. Elements of other versions in the old entry survive. */
	public static function saveItem(DOMDocument $doc, string $form, ?int $position, array $data, array $extra = []): void {
		$container = self::container($doc, $form, true);
		$items = self::children($container, 'item');
		$old = $position === null ? null : ($items[$position] ?? null);
		$item = self::build($doc, $form, $data, $old);
		foreach ($extra as $name => $value) {
			if (self::child($item, $name) === null) {
				self::append($doc, $item, $name, (string)$value);
			}
		}
		if ($old === null) {
			$container->appendChild($item);
		} else {
			$container->replaceChild($item, $old);
		}
	}

	public static function removeItem(DOMDocument $doc, string $form, int $position): void {
		$container = self::container($doc, $form, false);
		$item = self::children($container, 'item')[$position] ?? null;
		if ($item !== null) {
			$container->removeChild($item);
			if (self::children($container, 'item') === []) {
				self::root($doc, true)->removeChild($container);
			}
		}
	}

	/** Swap an entry with its neighbour: `-1` moves it up, `1` down. */
	public static function moveItem(DOMDocument $doc, string $form, int $position, int $direction): void {
		$items = self::children(self::container($doc, $form, false), 'item');
		$other = $items[$position + $direction] ?? null;
		$item = $items[$position] ?? null;
		if ($item === null || $other === null) {
			return;
		}
		$container = $item->parentNode;
		if ($direction < 0) {
			$container->insertBefore($item, $other);
		} else {
			$container->insertBefore($other, $item);
		}
	}

	/** The text of a child element of an entry the form does not know (for example the numeric `id`). */
	public static function extra(DOMDocument $doc, string $form, int $position, string $name): ?string {
		$item = self::items($doc, $form)[$position] ?? null;
		return $item === null ? null : self::text(self::child($item, $name));
	}
}
