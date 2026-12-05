<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;

/** Services > Threat Shield > Allowlist: domains that no list, anti-bypass rule or custom rule may block. */
final readonly class AllowlistPage implements PackagePage {
	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	public function values(): array {
		$config = $this->shield->current();
		$entries = [];
		foreach ($config->records('allowlist') as $index => $entry) $entries[] = ['index' => $index] + $entry;
		return ['revision' => $config->revision(), 'entries' => $entries,
			'enabled' => count(array_filter($entries, static fn(array $e): bool => $e['enabled']))];
	}

	/** An allowlist record for a domain, or null when an existing entry already covers it. */
	public static function entry(string $domain, bool $subdomains, string $comment, string $source, int $now): array {
		return ['domain' => $domain, 'subdomains' => $subdomains, 'enabled' => true, 'comment' => $comment, 'source' => $source, 'added' => $now];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$added = 0;
		$this->shield->commit($doc, $fields['revision'], function (ShieldConfig $config) use ($operation, $fields, &$added): array {
			$entries = $config->records('allowlist');
			$at = static function (int $index) use ($entries): int {
				if (!isset($entries[$index])) throw new InvalidField('index', 'This entry no longer exists.');
				return $index;
			};
			switch ($operation) {
				case 'entrySave':
					$comment = trim($fields['comment'] ?? '');
					if (isset($fields['index'])) {
						$index = $at($fields['index']);
						$domain = ShieldText::domain($fields['domain']) ?? throw new InvalidField('domain', 'Enter a domain name.');
						foreach ($entries as $i => $entry) {
							if ($i !== $index && $entry['domain'] === $domain) throw new InvalidField('domain', 'This domain is already allowed.');
						}
						$entries[$index] = array_replace($entries[$index], ['domain' => $domain, 'subdomains' => $fields['subdomains'], 'comment' => $comment]);
						return ['allowlist' => $entries];
					}
					$lines = ShieldText::lines($fields['domain']);
					if ($lines === []) throw new InvalidField('domain', 'Enter a domain name.');
					foreach ($lines as $line) {
						$domain = ShieldText::domain($line) ?? throw new InvalidField('domain', '"' . substr($line, 0, 60) . '" is not a valid domain.');
						if (ShieldText::allowedBy($entries, $domain) !== null) continue;
						$entries[] = self::entry($domain, $fields['subdomains'], $comment, 'manual', time());
						++$added;
					}
					return ['allowlist' => $entries];
				case 'entryToggle':
					$index = $at($fields['index']);
					$entries[$index]['enabled'] = !$entries[$index]['enabled'];
					return ['allowlist' => $entries];
				case 'entryDelete':
					unset($entries[$at($fields['index'])]);
					return ['allowlist' => array_values($entries)];
				case 'entryBulk':
					foreach (array_unique($fields['indices']) as $index) {
						$at($index);
						if ($fields['action'] === 'delete') unset($entries[$index]);
						else $entries[$index]['enabled'] = $fields['action'] === 'on';
					}
					return ['allowlist' => array_values($entries)];
			}
			throw new \InvalidArgumentException('Unknown Threat Shield operation.');
		});
		return ['saved' => true, 'added' => $added];
	}
}
