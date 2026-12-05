<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

/** Services > FreeRADIUS, page "ldap2". */
final readonly class Ldap2Page extends SectionPage {
	protected function page(): string {
		return 'ldap2';
	}
}
