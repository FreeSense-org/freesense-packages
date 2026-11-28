<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;
use RuntimeException;

/** Return only live public WireGuard observations under the separate status grant. */
final readonly class StatusPage implements PackagePage {
	public function values(): array {
		$store = new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		try {
			return ['available' => true] + (new WireGuardService($store))->status();
		} catch (RuntimeException | InvalidArgumentException) {
			return ['available' => false];
		}
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The WireGuard status page has no commands.');
	}
}
