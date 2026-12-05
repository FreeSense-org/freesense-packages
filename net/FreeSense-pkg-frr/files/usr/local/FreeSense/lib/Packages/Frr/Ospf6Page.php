<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

final class Ospf6Page extends FormPage {
	protected function page(): string {
		return 'frr-ospf6';
	}
}
