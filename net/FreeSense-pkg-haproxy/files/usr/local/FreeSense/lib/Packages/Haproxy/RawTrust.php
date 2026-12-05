<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use FreeSense\Http\Packages\RawGate;

/**
 * The record of who confirmed the raw content of the HAProxy forms: the shared {@see RawGate} bound to the HAProxy grant and trust file
 * (a private file outside the configuration), over the raw items of {@see Raw}. Raw content that arrives by backup, import, restore or
 * replica stays stored but is not rendered until a holder of {@see Raw::GRANT} confirms it on this appliance.
 */
final readonly class RawTrust {
	private RawGate $gate;

	public function __construct(string $path = Paths::RAW_TRUST) {
		$this->gate = new RawGate(Raw::GRANT, $path);
	}

	public function gate(): RawGate {
		return $this->gate;
	}

	/** True when there is no raw content, or the content is exactly what a holder confirmed. */
	public function trusted(array $data): bool {
		return $this->gate->trusted(Raw::items($data));
	}

	public function confirmedBy(): ?string {
		return $this->gate->confirmedBy();
	}

	public function confirm(array $data, string $by): void {
		$this->gate->confirm(Raw::items($data), $by);
	}
}
