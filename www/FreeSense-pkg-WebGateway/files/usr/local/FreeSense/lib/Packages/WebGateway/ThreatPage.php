<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/** Services > Web Gateway > Threat protection: the external ICAP service and the local antivirus scanner of the companion package. */
final readonly class ThreatPage extends FormPage {
	protected function page(): string {
		return 'threat';
	}
}
