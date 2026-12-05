<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZeroTier;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * The saved ZeroTier settings: `installedpackages/zerotier/config/enable`. A 1.2 configuration has no such element because the 1.2
 * package started the daemon at install; an absent section therefore means enabled.
 */
final readonly class ZeroTierPolicy {
	private function __construct(public bool $enabled) {}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$node = $doc->documentElement;
		foreach (['installedpackages', 'zerotier', 'config'] as $name) {
			$next = XmlFields::child($node, $name);
			if ($next === null) {
				if (!$create) {
					return null;
				}
				$next = $node->appendChild($doc->createElement($name));
			}
			$node = $next;
		}
		return $node;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$node = self::section($doc);
		$flag = $node === null ? null : XmlFields::optionalText($node, 'enable');
		if ($flag !== null && !in_array($flag, ['on', ''], true)) {
			throw new InvalidArgumentException('Invalid saved ZeroTier settings.');
		}
		return new self($flag === null || $flag === 'on');
	}

	public static function draft(bool $enabled): self {
		return new self($enabled);
	}

	public function revision(): string {
		return hash('sha256', 'zerotier:' . ($this->enabled ? 'on' : 'off'));
	}

	public function write(DOMDocument $doc): void {
		$node = self::section($doc, true);
		while ($node->firstChild !== null) {
			$node->removeChild($node->firstChild);
		}
		$node->appendChild($doc->createElement('enable'))->appendChild($doc->createTextNode($this->enabled ? 'on' : ''));
	}
}
