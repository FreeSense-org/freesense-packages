<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Status > CrowdSec Decisions: the active decisions with their origin and scenario, and removal of a decision. */
final readonly class DecisionsPage implements PackageQueryPage {
	private ConfigurationStore $store;
	private CrowdSecService $service;

	public function __construct(?ConfigurationStore $store = null, ?CrowdSecService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->service = $service ?? new CrowdSecService();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$settings = CrowdSecSettings::fromDocument($this->store->document());
		$running = $this->service->running();
		$decisions = $running ? $this->service->cli()->decisions($settings->community) : null;
		$all = $decisions ?? [];
		$origins = [];
		$scenarios = [];
		foreach ($all as $decision) {
			if ($decision['origin'] !== '') $origins[$decision['origin']] = ($origins[$decision['origin']] ?? 0) + 1;
			if ($decision['scenario'] !== '') $scenarios[$decision['scenario']] = true;
		}
		ksort($origins);
		$origin = (string)($query['origin'] ?? '');
		$shown = $origin === '' ? $all : array_values(array_filter($all, static fn(array $d): bool => $d['origin'] === $origin));
		return ['enable' => $settings->enable, 'running' => $running, 'failed' => $running && $decisions === null, 'origin' => $origin, 'origins' => $origins,
			'scenarios' => count($scenarios), 'total' => count($all), 'truncated' => count($shown) > CrowdSecCli::MAX_ROWS,
			'rows' => array_slice($shown, 0, CrowdSecCli::MAX_ROWS)];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'delete') throw new \LogicException('Unknown CrowdSec operation.');
		if (preg_match('/\A[0-9]{1,18}\z/D', $fields['id']) !== 1) throw new InvalidField('id', 'Choose a decision from the list.');
		if (!$this->service->running()) throw new PackageRefused('CrowdSec is not running, so no decision can be removed.');
		if (!$this->service->cli()->deleteDecision($fields['id'])) throw new PackageRefused('The decision could not be removed.');
		return ['deleted' => true];
	}
}
