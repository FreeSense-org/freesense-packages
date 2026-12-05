<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw text of the settings: `rawConfig` reaches telegraf.conf, where an `[[inputs.exec]]` section would run commands. Changing it needs
 * the strong grant {@see Raw::GRANT}, and the renderer writes it only while a holder confirmed exactly this content ({@see RawGate}).
 */
final class Raw {
	public const string GRANT = 'page-services-telegraf-advanced';
	public const array FIELDS = ['rawConfig'];

	/** @param array<string,mixed> $settings the approved or saved settings @return list<string> */
	public static function items(array $settings): array {
		return RawGate::scalarItems($settings, self::FIELDS);
	}

	/** The gate; the trust file is `/var/db/freesense-telegraf/raw-trust.json` unless a path is given (tests). */
	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT, 'telegraf') : new RawGate(self::GRANT, $path);
	}
}
