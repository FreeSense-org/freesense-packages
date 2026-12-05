<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Validation\InvalidField;

/** Services > Threat Shield > DNS rules: the custom AdGuard rules and the DNS rewrites. */
final readonly class RulesPage implements PackagePage {
	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	/** A/AAAA for an IP address answer, CNAME for a host name. */
	public static function type(string $answer): string {
		return match (true) {
			filter_var($answer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false => 'A',
			filter_var($answer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false => 'AAAA',
			default => 'CNAME',
		};
	}

	public function values(): array {
		$config = $this->shield->current();
		$counts = ['block' => 0, 'allow' => 0, 'hosts' => 0, 'comment' => 0];
		foreach (ShieldText::lines($config->get('custom_rules')) as $line) {
			$kind = ShieldText::ruleKind($line);
			if (isset($counts[$kind])) ++$counts[$kind];
		}
		$rewrites = [];
		foreach ($config->records('rewrites') as $index => $rewrite) $rewrites[] = ['index' => $index, 'type' => self::type($rewrite['answer'])] + $rewrite;
		return ['revision' => $config->revision(), 'custom_rules' => $config->get('custom_rules'), 'counts' => $counts, 'rewrites' => $rewrites];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$this->shield->commit($doc, $fields['revision'], function (ShieldConfig $config) use ($operation, $fields): array {
			$rewrites = $config->records('rewrites');
			$at = static function (int $index) use ($rewrites): int {
				if (!isset($rewrites[$index])) throw new InvalidField('index', 'This rewrite no longer exists.');
				return $index;
			};
			switch ($operation) {
				case 'rulesSave':
					return ['custom_rules' => trim(str_replace("\r\n", "\n", $fields['custom_rules']))];
				case 'rewriteSave':
					$row = ['domain' => strtolower(trim($fields['domain'])), 'answer' => trim($fields['answer']), 'enabled' => true];
					if (!ShieldText::rewriteDomain($row['domain'])) throw new InvalidField('domain', 'Enter a host name, optionally starting with *.');
					if (!ShieldText::rewriteAnswer($row['answer'])) throw new InvalidField('answer', 'Enter an IP address or a host name.');
					if (isset($fields['index'])) {
						$index = $at($fields['index']);
						$rewrites[$index] = ['enabled' => $rewrites[$index]['enabled']] + $row;
					} else {
						$rewrites[] = $row;
					}
					return ['rewrites' => $rewrites];
				case 'rewriteToggle':
					$index = $at($fields['index']);
					$rewrites[$index]['enabled'] = !$rewrites[$index]['enabled'];
					return ['rewrites' => $rewrites];
				case 'rewriteDelete':
					unset($rewrites[$at($fields['index'])]);
					return ['rewrites' => array_values($rewrites)];
			}
			throw new \InvalidArgumentException('Unknown Threat Shield operation.');
		});
		return ['saved' => true];
	}
}
