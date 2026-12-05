<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

final class RipPage extends FormPage {
	protected function page(): string {
		return 'frr-rip';
	}
}
