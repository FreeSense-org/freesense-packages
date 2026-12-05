<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use FreeSense\Http\Packages\PackageRefused;

/** Services > Web Gateway > Feeds: scheduled HTTPS feed lists, their limits, and an update on demand. */
final readonly class FeedsPage extends FormPage {
	protected function page(): string {
		return 'feeds';
	}

	public function values(): array {
		$feeds = $this->gateway->service->feeds();
		return parent::values() + ['compiled' => $feeds->status()];
	}

	protected function command(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'update') {
			throw new \InvalidArgumentException('Unknown Web Gateway operation.');
		}
		[$settings, $context] = $this->gateway->load($doc);
		$status = $this->gateway->service->feeds()->update($settings);
		if ($settings['enable'] === 'on') {
			$this->gateway->service->apply($settings, $context);
		}
		return ['entries' => $status['entries']];
	}
}
