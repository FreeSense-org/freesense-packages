<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * Read and write one package section of the pinned 1.2 layout, `installedpackages/<name>/config`, as plain text elements.
 * A flag is the text `on`; rows repeat under their own tag. Elements this release does not know are left alone.
 */
final class TailscaleConfig {
	public static function section(DOMDocument $doc, string $name, bool $create = false): ?DOMElement {
		$node = $doc->documentElement;
		foreach (['installedpackages', $name, 'config'] as $part) {
			$next = XmlFields::child($node, $part);
			if ($next === null) {
				if (!$create) {
					return null;
				}
				$next = $node->appendChild($doc->createElement($part));
			}
			$node = $next;
		}
		return $node;
	}

	/** @return array<string,string> */
	public static function texts(?DOMElement $section): array {
		$values = [];
		foreach ($section?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->childElementCount === 0 && !isset($values[$child->tagName])) {
				$values[$child->tagName] = $child->textContent;
			}
		}
		return $values;
	}

	/** @return list<array<string,string>> */
	public static function rows(?DOMElement $section, string $tag): array {
		$rows = [];
		foreach ($section?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->tagName === $tag) {
				$rows[] = self::texts($child);
			}
		}
		return $rows;
	}

	public static function flag(array $texts, string $name, bool $default): bool {
		if (!array_key_exists($name, $texts)) {
			return $default;
		}
		if (!in_array($texts[$name], ['on', ''], true)) {
			throw new InvalidArgumentException('Invalid saved Tailscale flag.');
		}
		return $texts[$name] === 'on';
	}

	/** @param array<string,string|bool|null> $values a string is stored, true is `on`, false or null removes the element */
	public static function write(DOMDocument $doc, DOMElement $section, array $values): void {
		foreach ($values as $name => $value) {
			foreach (iterator_to_array($section->childNodes) as $child) {
				if ($child instanceof DOMElement && $child->tagName === $name && $child->childElementCount === 0) {
					$section->removeChild($child);
				}
			}
			if ($value === false || $value === null) {
				continue;
			}
			$section->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value === true ? 'on' : $value));
		}
	}

	/** @param list<array<string,string>> $rows */
	public static function writeRows(DOMDocument $doc, DOMElement $section, string $tag, array $rows): void {
		foreach (iterator_to_array($section->childNodes) as $child) {
			if ($child instanceof DOMElement && $child->tagName === $tag) {
				$section->removeChild($child);
			}
		}
		foreach ($rows as $row) {
			$element = $section->appendChild($doc->createElement($tag));
			foreach ($row as $name => $value) {
				$element->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value));
			}
		}
	}
}
