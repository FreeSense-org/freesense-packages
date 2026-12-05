<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw field of the package: the custom objects. Their parameters are pasted into the syslog-ng configuration, which syslog-ng reads as
 * root (program(), file(), pipe(), python blocks), so the whole list needs the strong grant {@see Raw::GRANT} and is rendered only while
 * a holder has confirmed exactly this content ({@see RawGate}).
 */
final class Raw {
	public const string GRANT = 'page-services-syslogng-advanced';
	public const array FIELDS = ['objects'];

	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT, 'syslog-ng') : new RawGate(self::GRANT, $path);
	}

	/** One item per object, so that the order of the list does not matter. @return list<string> */
	public static function items(array $objects): array {
		$items = [];
		foreach ($objects as $object) {
			$items[] = 'objects/' . ($object['type'] ?? '') . '/' . ($object['name'] ?? '') . '=' . json_encode($object, JSON_THROW_ON_ERROR);
		}
		sort($items, SORT_STRING);
		return $items;
	}
}
