<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * The saved FreeRADIUS pages in the pinned 1.2 layout: `installedpackages/<package>/config` repeated once per list entry, or once for
 * a settings page, with plain text elements named like the 1.2 form fields. A flag is the text `on`. Elements this release does not
 * edit (one-time password and quota fields of a 1.2 entry) are left as they are.
 */
final class RadiusSections {
	public const int MAX_ROWS = 4096;

	/** @return array{package:string,rows:bool,fields:array<string,array<string,mixed>>} */
	public static function page(string $page): array {
		return FieldCatalog::SECTIONS[$page] ?? throw new InvalidArgumentException('Unknown FreeRADIUS page.');
	}

	/** @return list<DOMElement> the `config` elements of the page's package */
	public static function configs(DOMDocument $doc, string $package, bool $create = false): array {
		$parent = XmlFields::child($doc->documentElement, 'installedpackages');
		if ($parent === null && $create) {
			$parent = $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		}
		$section = $parent === null ? null : XmlFields::child($parent, $package);
		if ($section === null && $create) {
			$section = $parent->appendChild($doc->createElement($package));
		}
		$configs = [];
		foreach ($section?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'config') {
				$configs[] = $child;
			}
		}
		if (count($configs) > self::MAX_ROWS) {
			throw new InvalidArgumentException('The FreeRADIUS configuration holds too many entries.');
		}
		return $configs;
	}

	private static function text(DOMElement $config, string $name): ?string {
		foreach ($config->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				if ($child->childElementCount > 0) {
					throw new InvalidArgumentException('Invalid saved FreeRADIUS value.');
				}
				return $child->textContent;
			}
		}
		return null;
	}

	/**
	 * One entry's fields, secrets included (for the runtime). A flag is a bool; a text or selection missing from the saved element
	 * takes its 1.2 default.
	 * @return array<string,string|bool>
	 */
	public static function values(DOMElement|null $config, string $page): array {
		$values = [];
		foreach (self::page($page)['fields'] as $name => $field) {
			$saved = $config === null ? null : self::text($config, $name);
			if ($field['kind'] === 'flag') {
				if ($saved !== null && !in_array($saved, ['on', ''], true)) {
					throw new InvalidArgumentException('Invalid saved FreeRADIUS flag.');
				}
				$values[$name] = $config === null ? ($field['default'] === 'on') : $saved === 'on';
				continue;
			}
			$value = $saved ?? (string)($field['default'] ?? '');
			if ($field['kind'] === 'enum' && $value === '') {
				$value = (string)($field['default'] ?? '');
			}
			if ($field['kind'] === 'enum' && !in_array($value, $field['choices'], true)) {
				throw new InvalidArgumentException('Invalid saved FreeRADIUS selection.');
			}
			$values[$name] = $value;
		}
		return $values;
	}

	/** @return list<array<string,string|bool>> */
	public static function rows(DOMDocument $doc, string $page): array {
		return array_map(static fn(DOMElement $config): array => self::values($config, $page), self::configs($doc, self::page($page)['package']));
	}

	/** @return array<string,string|bool> */
	public static function one(DOMDocument $doc, string $page): array {
		return self::values(self::configs($doc, self::page($page)['package'])[0] ?? null, $page);
	}

	/** What a page may show: the saved values without the secrets, and the names of the secrets that are set. */
	public static function visible(array $values, string $page): array {
		$secrets = [];
		foreach (self::page($page)['fields'] as $name => $field) {
			if ($field['kind'] === 'secret') {
				if ($values[$name] !== '') {
					$secrets[] = $name;
				}
				unset($values[$name]);
			}
		}
		return $values + ['secretsSet' => $secrets];
	}

	/** Changes whenever anything this page saves changes. */
	public static function revision(DOMDocument $doc, string $page): string {
		$rows = self::page($page)['rows'] ? self::rows($doc, $page) : [self::one($doc, $page)];
		return hash('sha256', $page . "\n" . json_encode($rows, JSON_THROW_ON_ERROR));
	}

	private static function write(DOMDocument $doc, DOMElement $config, string $page, array $values): void {
		foreach (self::page($page)['fields'] as $name => $field) {
			if (!array_key_exists($name, $values)) {
				continue;
			}
			foreach (iterator_to_array($config->childNodes) as $child) {
				if ($child instanceof DOMElement && $child->tagName === $name) {
					$config->removeChild($child);
				}
			}
			$value = $values[$name];
			if ($field['kind'] === 'flag') {
				if ($value === true) {
					$config->appendChild($doc->createElement($name))->appendChild($doc->createTextNode('on'));
				}
				continue;
			}
			$config->appendChild($doc->createElement($name))->appendChild($doc->createTextNode((string)$value));
		}
	}

	/** Save an entry (a list page: `$index` null adds one) or the settings of the page. Values not given keep their saved text. */
	public static function save(DOMDocument $doc, string $page, ?int $index, array $values): void {
		$definition = self::page($page);
		$configs = self::configs($doc, $definition['package'], true);
		if ($definition['rows']) {
			if ($index === null) {
				if (count($configs) >= self::MAX_ROWS) {
					throw new InvalidArgumentException('No more entries can be saved.');
				}
				$section = XmlFields::child(XmlFields::child($doc->documentElement, 'installedpackages'), $definition['package']);
				$config = $section->appendChild($doc->createElement('config'));
			} else {
				$config = $configs[$index] ?? throw new InvalidArgumentException('The entry no longer exists.');
			}
		} else {
			if ($configs === []) {
				$section = XmlFields::child(XmlFields::child($doc->documentElement, 'installedpackages'), $definition['package']);
				$configs[] = $section->appendChild($doc->createElement('config'));
			}
			$config = $configs[0];
		}
		self::write($doc, $config, $page, $values);
	}

	public static function remove(DOMDocument $doc, string $page, int $index): void {
		$configs = self::configs($doc, self::page($page)['package']);
		($configs[$index] ?? throw new InvalidArgumentException('The entry no longer exists.'))->remove();
	}

	public static function move(DOMDocument $doc, string $page, int $index, string $direction): void {
		$configs = self::configs($doc, self::page($page)['package']);
		$other = $index + ($direction === 'up' ? -1 : 1);
		if (!isset($configs[$index], $configs[$other])) {
			throw new InvalidArgumentException('The entry cannot move further.');
		}
		if ($direction === 'up') {
			$configs[$other]->before($configs[$index]);
		} else {
			$configs[$index]->before($configs[$other]);
		}
	}
}
