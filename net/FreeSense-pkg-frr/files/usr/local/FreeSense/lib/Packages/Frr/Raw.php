<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use DOMDocument;
use FreeSense\Http\Packages\RawGate;

/**
 * The raw routing configuration: the saved `frr.conf` of the Raw Config form and the per-daemon texts an import may carry. They reach the
 * routing daemons as root without a typed check, so setting them needs {@see Raw::GRANT} and the renderer uses them only while a holder
 * confirmed exactly this content ({@see RawGate}).
 */
final class Raw {
	public const string GRANT = 'page-services-frr-advanced';
	public const string STATE = 'frr';
	/** The gated field of the Raw Config form. */
	public const array FIELDS = ['frr'];
	private const array DAEMONS = ['zebra', 'bgpd', 'ospfd', 'ospf6d', 'ripd', 'bfdd'];

	public static function gate(?string $path = null): RawGate {
		return $path === null ? RawGate::forPackage(self::GRANT, self::STATE) : new RawGate(self::GRANT, $path);
	}

	/** @return list<string> every raw item stored in the document */
	public static function items(DOMDocument $doc): array {
		$items = RawGate::scalarItems(Store::read($doc, 'raw'), self::FIELDS, 'raw');
		foreach (self::DAEMONS as $daemon) {
			array_push($items, ...RawGate::scalarItems([$daemon => Store::rawDaemon($doc, $daemon)], [$daemon], 'daemon'));
		}
		sort($items, SORT_STRING);
		return $items;
	}
}
