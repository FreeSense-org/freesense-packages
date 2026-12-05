<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;

/** Services > Suricata > Advanced: rule sources, rule updates, GeoLite2, blocking and logging defaults, notifications and package removal. */
final readonly class GlobalPage implements PackagePage {
	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		$c = $this->suricata->current();
		return array_intersect_key($c->data['config'], array_flip([...Spec::advancedKeys(), 'extra_rules'])) + ['revision' => $c->revision(), 'configured' => $c->configured,
			'lastUpdate' => $this->suricata->service->updater()->lastRun()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Suricata operation.');
		$revision = $fields['revision'];
		unset($fields['revision']);
		$this->suricata->commit($doc, $revision, static function (Config $c) use ($fields): array {
			$next = $c->withGlobal($fields);
			// Rule sets that were switched off (or are deprecated and hidden) leave the interfaces' categories.
			return ['config' => $next->data['config'], 'rule' => Service::pruned($next)];
		}, static function (Config $before, Config $after): array {
			$old = array_column($before->interfaces(), 'rulesets', 'uuid');
			return array_values(array_filter(array_column($after->interfaces(), 'uuid'), static fn(string $u): bool => ($old[$u] ?? null) !== $after->interface($u)['rulesets']));
		}, true);
		return ['saved' => true];
	}
}
