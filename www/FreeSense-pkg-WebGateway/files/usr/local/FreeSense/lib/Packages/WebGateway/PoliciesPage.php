<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\Http\Packages\PackageQueryPage;

/** Services > Web Gateway > Policies: allow and block lists, limits, schedules, and a simulator for one destination. */
final readonly class PoliciesPage extends FormPage implements PackageQueryPage {
	protected function page(): string {
		return 'policies';
	}

	public function queryValues(array $query): array {
		$values = $this->values();
		$host = trim((string)($query['host'] ?? ''));
		if ($host === '') {
			return $values;
		}
		[$settings] = $this->gateway->load($this->gateway->store->document());
		return $values + ['simulation' => Simulator::decide($settings, $this->gateway->service->feeds()->domains(), $host)];
	}
}
