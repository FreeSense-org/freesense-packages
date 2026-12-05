<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Services > Suricata > Categories: which rule categories each interface enforces. */
final readonly class CategoriesPage implements PackagePage {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	/** The source a category file comes from, for grouping. */
	public static function source(string $file): string {
		return match (true) {
			str_starts_with($file, 'emerging-') => 'Emerging Threats Open',
			str_starts_with($file, 'etpro-') => 'Emerging Threats Pro',
			str_starts_with($file, 'snort_') => 'Snort Subscriber',
			str_starts_with($file, 'GPLv2_') => 'Snort GPLv2 Community',
			str_starts_with($file, 'extrarule-') => 'Extra rules',
			in_array($file, Sources::DEFAULT_RULES, true) => 'Suricata events',
			default => 'abuse.ch',
		};
	}

	public function values(): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$categories = $this->suricata->service->categories($c);
		$labels = Service::labels($doc);
		$rows = array_map(static fn(array $r): array => ['uuid' => $r['uuid'], 'descr' => $r['descr'] !== '' ? $r['descr'] : ($labels[$r['interface']] ?? $r['interface']),
			'rulesets' => $r['rulesets'], 'autoflowbitrules' => $r['autoflowbitrules'], 'enable' => $r['enable']], $c->interfaces());
		return ['revision' => $c->revision(), 'interfaces' => $rows, 'categories' => array_map(static fn(string $n): array => ['name' => $n, 'source' => self::source($n)], $categories),
			'updated' => $this->suricata->service->updater()->lastRun()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Suricata operation.');
		$known = $this->suricata->service->categories($this->suricata->config($doc));
		$this->suricata->commit($doc, $fields['revision'], static function (Config $c) use ($fields, $known): array {
			$rows = $c->interfaces();
			$index = array_search($fields['uuid'], array_column($rows, 'uuid'), true);
			if ($index === false) throw new PackageRefused('This Suricata interface no longer exists.');
			foreach ($fields['rulesets'] as $name) {
				if (!in_array($name, $known, true)) throw new InvalidField('rulesets', '"' . substr($name, 0, 60) . '" is not an installed rule category.');
			}
			$rows[$index]['rulesets'] = $fields['rulesets'];
			$rows[$index]['autoflowbitrules'] = $fields['autoflowbitrules'];
			return ['rule' => $rows];
		}, [$fields['uuid']], true);
		return ['saved' => true];
	}
}
