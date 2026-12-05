<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;

/** Services > CrowdSec > Alerts: the latest alerts the engine raised (read only). */
final readonly class AlertsPage implements PackagePage {
	private CrowdSecService $service;

	public function __construct(?CrowdSecService $service = null) {
		$this->service = $service ?? new CrowdSecService();
	}

	public function values(): array {
		$running = $this->service->running();
		$alerts = $running ? $this->service->cli()->alerts() : null;
		return ['running' => $running, 'failed' => $running && $alerts === null, 'rows' => $alerts ?? []];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new \LogicException('This CrowdSec page has no operations.');
	}
}
