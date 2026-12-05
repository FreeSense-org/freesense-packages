<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use RuntimeException;

/**
 * The saved CrowdSec settings: the elements of `installedpackages/crowdsec` of the Development 1.2 package. `enable` is `on` or `off`
 * as in 1.2; `community` (`on` or absent) is new and optional: it also blocks the addresses of the CrowdSec community blocklist.
 */
final readonly class CrowdSecSettings {
	public function __construct(public bool $enable = false, public bool $community = false) {}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages', 'crowdsec'] as $name) {
			$next = XmlFields::child($parent, $name);
			if ($next === null && !$create) return null;
			$parent = $next ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	private static function flag(?DOMElement $section, string $name): bool {
		$value = $section === null ? null : XmlFields::optionalText($section, $name);
		if ($value !== null && !in_array($value, ['on', 'off', ''], true)) {
			throw new RuntimeException('Invalid saved CrowdSec setting.');
		}
		return $value === 'on';
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		return new self(self::flag($section, 'enable'), self::flag($section, 'community'));
	}

	public function write(DOMDocument $doc): void {
		$section = self::section($doc, true);
		foreach (['enable' => $this->enable, 'community' => $this->community] as $name => $on) {
			$field = XmlFields::child($section, $name) ?? $section->appendChild($doc->createElement($name));
			$field->textContent = $on ? 'on' : 'off';
		}
	}

	/** The page's guard against a change made elsewhere while it was open. */
	public function revision(): string {
		return hash('sha256', 'crowdsec:' . ($this->enable ? 'on' : 'off') . ':' . ($this->community ? 'on' : 'off'));
	}
}
