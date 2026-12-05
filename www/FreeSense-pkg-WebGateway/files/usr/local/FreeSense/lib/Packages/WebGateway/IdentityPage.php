<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/** Services > Web Gateway > Authentication: who must sign in before the proxy serves them. */
final readonly class IdentityPage extends FormPage {
	protected function page(): string {
		return 'identity';
	}
}
