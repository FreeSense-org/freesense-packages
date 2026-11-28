<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\Packages\ConfirmedPackagePage;
use InvalidArgumentException;

/** Expose the revisioned public draft and delegate activation under the confirmed firewall policy. */
final readonly class ManagementPage implements ConfirmedPackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		return (new Settings($this->store))->snapshot($this->store->document());
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		return (new Settings($this->store))->execute($operation, $fields, $doc);
	}

	public function executeConfirmed(string $operation, array $fields, DOMDocument $doc, SavedCandidate $active): array {
		if ($operation !== 'apply' || !is_string($fields['revision'] ?? null)) {
			throw new InvalidArgumentException('Expected a saved WireGuard revision to apply.');
		}
		return (new WireGuardService($this->store))->applyConfirmed($doc, $fields['revision'], $active);
	}
}
