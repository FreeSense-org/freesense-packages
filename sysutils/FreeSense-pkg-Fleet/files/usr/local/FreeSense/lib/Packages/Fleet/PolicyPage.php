<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class PolicyPage implements PackageQueryPage {
	private ControllerPolicies $policies;

	public function __construct() {
		$this->policies = new ControllerPolicies(new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense'));
	}

	public function values(): array { return $this->policies->view(time()); }
	public function queryValues(array $query): array { return $this->values(); }

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$this->policies->change($operation, $fields, time());
		return ['saved'=>true];
	}
}
