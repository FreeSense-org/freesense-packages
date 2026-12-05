<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw field of the Zabbix Proxy page (advancedParams): text that reaches a configuration read by a privileged daemon. Setting or changing it
 * needs {@see Raw::GRANT}, and the renderer emits it only while a holder confirmed exactly this content ({@see RawGate}).
 */
final class Raw {
	public const string GRANT = 'page-services-zabbix-proxy-advanced';
	/** @var list<string> */
	public const array FIELDS = ['advancedParams'];

	/** @return list<string> the raw items of saved settings */
	public static function items(array $settings): array {
		$values = ['advancedParams'=>trim((string)($settings['advancedParams'] ?? ''))];
		return RawGate::scalarItems($values,self::FIELDS);
	}

	/** The gate of this package; the path is injectable for tests. */
	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT,'zabbix-proxy') : new RawGate(self::GRANT,$path);
	}
}
