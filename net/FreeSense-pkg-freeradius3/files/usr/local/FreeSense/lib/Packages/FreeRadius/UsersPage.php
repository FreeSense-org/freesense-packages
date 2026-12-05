<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

/** Services > FreeRADIUS, page "users". */
final readonly class UsersPage extends SectionPage {
	protected function page(): string {
		return 'users';
	}
}
