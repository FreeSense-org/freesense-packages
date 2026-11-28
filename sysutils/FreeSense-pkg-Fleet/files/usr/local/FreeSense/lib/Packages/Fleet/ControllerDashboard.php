<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;

final class ControllerDashboard implements PackagePage {
	public function values():array {
		return (new ControllerCatalog(new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense')))->view(false);
	}
	public function execute(string $operation,array $fields,DOMDocument $doc):array {
		throw new \InvalidArgumentException('Fleet dashboard access is read-only.');
	}
}
