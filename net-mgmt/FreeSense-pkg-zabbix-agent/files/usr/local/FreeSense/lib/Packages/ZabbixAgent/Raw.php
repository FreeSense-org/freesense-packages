<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw field of the Zabbix Agent page (userParameters): text that reaches a configuration read by a privileged daemon. Setting or changing it
 * needs {@see Raw::GRANT}, and the renderer emits it only while a holder confirmed exactly this content ({@see RawGate}).
 */
final class Raw {
	public const string GRANT = 'page-services-zabbix-agent-advanced';
	/** @var list<string> */
	public const array FIELDS = ['userParameters'];

	/** @return list<string> the raw items of saved settings */
	public static function items(array $settings): array {
		$values = [];
		if (!empty($settings['userParameters'])) $values['userParameters'] = $settings['userParameters'];
		return RawGate::scalarItems($values,self::FIELDS);
	}

	/** The gate of this package; the path is injectable for tests. */
	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT,'zabbix-agent') : new RawGate(self::GRANT,$path);
	}
}
