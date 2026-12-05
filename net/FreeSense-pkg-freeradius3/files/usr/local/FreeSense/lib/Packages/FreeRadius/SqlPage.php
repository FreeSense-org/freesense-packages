<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

/** Services > FreeRADIUS, page "sql". */
final readonly class SqlPage extends SectionPage {
	protected function page(): string {
		return 'sql';
	}
}
