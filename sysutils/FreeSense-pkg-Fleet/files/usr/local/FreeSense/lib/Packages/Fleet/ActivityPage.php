<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class ActivityPage implements PackageQueryPage {
	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$vault = new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		return ['events' => $vault->inspect(static fn(array $db): array => ActivityLog::listing($db, $query))];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new \InvalidArgumentException('Fleet activity is read-only.');
	}
}
