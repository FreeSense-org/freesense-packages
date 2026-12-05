<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

final class FrontendsPage extends HaproxyPage {
	protected function page(): string {
		return 'haproxy-frontends';
	}
}
