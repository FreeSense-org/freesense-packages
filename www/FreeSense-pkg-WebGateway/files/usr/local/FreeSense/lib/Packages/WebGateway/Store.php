<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;

/**
 * Reads and writes `installedpackages/webgateway` in the layout of the pinned Development 1.2 package: one flat element per
 * setting, `schema` 2, checked boxes as `on`, lists as comma separated text and text areas as base64. Every setting is written,
 * an empty one as an empty element, because the pinned package's defaults would otherwise return for a box that was cleared.
 * Elements this package does not know are kept. A section of another schema reads as the defaults, as in 1.2.
 */
final class Store {
	private static function section(DOMDocument $doc, bool $create): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages', Spec::SECTION] as $name) {
			$child = XmlFields::child($parent, $name);
			if ($child === null) {
				if (!$create) {
					return null;
				}
				$child = $parent->appendChild($doc->createElement($name));
			}
			$parent = $child;
		}
		return $parent;
	}

	/** @return array<string,mixed> every setting; lists are arrays and text areas are decoded */
	public static function read(DOMDocument $doc): array {
		$settings = Spec::defaults();
		$section = self::section($doc, false);
		if ($section === null || XmlFields::optionalText($section, 'schema') !== Spec::SCHEMA) {
			return $settings;
		}
		foreach (Spec::fields() as $name => $field) {
			$text = XmlFields::optionalText($section, $name);
			if (XmlFields::child($section, $name) === null) {
				continue;
			}
			$text = trim((string)$text);
			$settings[$name] = match ($field['type']) {
				'l' => array_values(array_filter(array_map('trim', explode(',', $text)), static fn(string $item): bool => $item !== '')),
				'x' => self::decode($text),
				default => $text,
			};
		}
		return $settings;
	}

	private static function decode(string $text): string {
		if ($text === '') {
			return '';
		}
		$decoded = base64_decode($text, true);
		return str_replace("\r", '', $decoded === false ? $text : $decoded);
	}

	/** @param array<string,mixed> $settings */
	public static function write(DOMDocument $doc, array $settings): void {
		$section = self::section($doc, true);
		$kept = [];
		foreach (XmlFields::elements($section) as $element) {
			if ($element->tagName !== 'schema' && !isset(Spec::fields()[$element->tagName])) {
				$kept[] = $element->cloneNode(true);
			}
		}
		while ($section->firstChild !== null) {
			$section->removeChild($section->firstChild);
		}
		$put = static function (string $name, string $value) use ($doc, $section): void {
			$section->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value));
		};
		$put('schema', Spec::SCHEMA);
		foreach (Spec::fields() as $name => $field) {
			$value = $settings[$name] ?? $field['default'];
			$put($name, match ($field['type']) {
				'l' => implode(',', (array)$value),
				'x' => (string)$value === '' ? '' : base64_encode(str_replace("\r\n", "\n", trim((string)$value))),
				default => (string)$value,
			});
		}
		foreach ($kept as $element) {
			$section->appendChild($element);
		}
	}
}
