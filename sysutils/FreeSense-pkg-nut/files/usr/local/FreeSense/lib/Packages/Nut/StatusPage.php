<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Nut;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;

final class StatusPage implements PackagePage {
	public function values(): array { return (new Settings())->status(); }
	public function execute(string $operation,array $fields,DOMDocument $doc): array { throw new InvalidArgumentException('UPS status is read only.'); }
}
