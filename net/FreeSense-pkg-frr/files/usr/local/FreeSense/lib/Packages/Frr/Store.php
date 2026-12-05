<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use DOMDocument;
use DOMElement;
use InvalidArgumentException;

/**
 * Reads and writes the pinned Development 1.2 package elements below `installedpackages` (`frr/config`, `frrbgp/config`,
 * `frrglobalacls/config` ...). A record is one `config` element, a list has one `config` element per entry, and repeated
 * sub-records are `row` elements. Values stay text as in 1.2: a checked box is `on`, an empty value is absent and a text area is
 * base64. Elements this package does not know are kept when a record is saved.
 */
final class Store {
	private static function packages(DOMDocument $doc, bool $create): ?DOMElement {
		$root = $doc->documentElement;
		foreach ($root->childNodes as $node) {
			if ($node instanceof DOMElement && $node->localName === 'installedpackages') {
				return $node;
			}
		}
		return $create ? $root->appendChild($doc->createElement('installedpackages')) : null;
	}

	private static function section(DOMDocument $doc, string $name, bool $create): ?DOMElement {
		$packages = self::packages($doc, $create);
		foreach ($packages?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->localName === $name) {
				return $node;
			}
		}
		return $create ? $packages->appendChild($doc->createElement($name)) : null;
	}

	/** @return list<DOMElement> */
	private static function children(DOMElement $parent, string $name): array {
		$found = [];
		foreach ($parent->childNodes as $node) {
			if ($node instanceof DOMElement && $node->localName === $name) {
				$found[] = $node;
			}
		}
		return $found;
	}

	private static function decode(DOMElement $config, array $fields): array {
		$data = [];
		foreach ($config->childNodes as $node) {
			if (!$node instanceof DOMElement) {
				continue;
			}
			$name = $node->localName;
			$spec = $fields[$name] ?? null;
			if ($spec === null) {
				continue;
			}
			if ($spec['type'] === 'rows') {
				$row = self::decode($node, $spec['fields']);
				if ($row !== []) {
					$data[$name][] = $row;
				}
				continue;
			}
			$text = trim($node->textContent);
			if ($spec['type'] === 'x') {
				$decoded = base64_decode($text, true);
				$text = $decoded === false ? '' : str_replace("\r", '', $decoded);
			}
			if ($text !== '') {
				$data[$name] = $text;
			}
		}
		return $data;
	}

	/** @return array<string,mixed>|list<array<string,mixed>> a record, or the entries of a list */
	public static function read(DOMDocument $doc, string $id): array {
		$form = Spec::forms()[$id];
		$section = self::section($doc, $form['section'], false);
		$configs = $section === null ? [] : self::children($section, 'config');
		if ($form['kind'] === 'record') {
			return $configs === [] ? [] : self::decode($configs[0], $form['fields']);
		}
		return array_values(array_filter(array_map(static fn(DOMElement $config): array => self::decode($config, $form['fields']), $configs)));
	}

	public const string MASK = '********';

	/** Password fields and complete raw configurations may only be replaced, cleared or kept by the editor. */
	public static function secret(array $field): bool {
		return ($field['rule'] ?? '') === 'password' || $field['type'] === 'x';
	}

	private static function mask(array $fields, array $row): array {
		foreach ($row as $name => $value) {
			$field = $fields[$name];
			if ($field['type'] === 'rows') {
				$row[$name] = array_map(static fn(array $item): array => self::mask($field['fields'], $item), $value);
			} elseif (self::secret($field)) {
				$row[$name] = self::MASK;
			}
		}
		return $row;
	}

	public static function visible(DOMDocument $doc, string $id): array {
		$form = Spec::forms()[$id];
		$mask = static fn(array $record): array => self::mask($form['fields'], $record);
		$data = self::read($doc, $id);
		return $form['kind'] === 'record' ? $mask($data) : array_map($mask, $data);
	}

	/** A raw per-daemon configuration the package keeps in `frrglobalraw` beside the form fields (`zebra`, `bgpd` ...), decoded. */
	public static function rawDaemon(DOMDocument $doc, string $daemon): string {
		$section = self::section($doc, 'frrglobalraw', false);
		$configs = $section === null ? [] : self::children($section, 'config');
		foreach (($configs[0] ?? null)?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->localName === $daemon) {
				$decoded = base64_decode(trim($node->textContent), true);
				return $decoded === false ? '' : str_replace("\r", '', $decoded);
			}
		}
		return '';
	}

	private static function encode(DOMDocument $doc, DOMElement $config, array $fields, array $data): void {
		foreach ($fields as $name => $spec) {
			if ($spec['type'] === 'rows') {
				foreach ($data[$name] ?? [] as $row) {
					$element = $config->appendChild($doc->createElement($name));
					self::encode($doc, $element, $spec['fields'], $row);
				}
				continue;
			}
			$value = $data[$name] ?? '';
			if (!is_string($value) || $value === '') {
				continue;
			}
			if ($spec['type'] === 'x') {
				$value = base64_encode($value);
			}
			$config->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value));
		}
	}

	private static function encodeConfig(DOMDocument $doc, array $fields, array $data, ?DOMElement $old = null): DOMElement {
		$config = $doc->createElement('config');
		// Elements of other versions or tools survive a save, first so the order of known elements is the form's.
		foreach ($old?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && !isset($fields[$node->localName])) {
				$config->appendChild($node->cloneNode(true));
			}
		}
		self::encode($doc, $config, $fields, $data);
		return $config;
	}

	/** Replace the single record or the requested visible list entry; keep all other XML nodes intact. */
	public static function write(DOMDocument $doc, string $id, array $data, ?int $position = null): void {
		$form = Spec::forms()[$id];
		$section = self::section($doc, $form['section'], true);
		$configs = self::children($section, 'config');
		if ($form['kind'] === 'record') {
			$old = $configs[0] ?? null;
		} else {
			$visible = array_values(array_filter($configs, static fn(DOMElement $node): bool => self::decode($node, $form['fields']) !== []));
			$old = $position === null ? null : $visible[$position];
		}
		if ($form['kind'] === 'list' && $data === [] && $old !== null) {
			$section->removeChild($old);
			return;
		}
		$new = self::encodeConfig($doc, $form['fields'], $data, $old);
		if ($old === null) {
			$section->appendChild($new);
		} else {
			$section->replaceChild($new, $old);
		}
	}

	/** @throws InvalidArgumentException when the data is not a list for a list form */
	public static function requireList(string $id, array $data): void {
		if ((Spec::forms()[$id]['kind'] === 'list') !== array_is_list($data) && $data !== []) {
			throw new InvalidArgumentException('Unexpected FRR data shape.');
		}
	}
}
