<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use FreeSense\Http\Packages\RawGate;

/**
 * The raw-text field of the interface forms: `configpassthru` is appended to suricata.yaml, which Suricata reads as root, so it can name any
 * top-level key (include, rule-files, lua, unix-command, output files). Setting or changing it needs the strong grant {@see Raw::GRANT}, and
 * the renderer writes it only while a holder confirmed exactly this content on this appliance ({@see RawGate}, the record is a private file
 * outside the configuration, see {@see Paths::rawTrust()}). The ordinary page grant never reaches it.
 */
final class Raw {
	public const string GRANT = 'page-services-suricata-advanced';
	/** @var list<string> the interface fields that need the grant */
	public const array FIELDS = ['configpassthru'];

	public static function gate(?Paths $paths = null): RawGate {
		return new RawGate(self::GRANT, ($paths ?? new Paths())->rawTrust());
	}

	/**
	 * Every raw item of the interfaces, one per interface that has pass-through text, scoped by the interface instance.
	 * @param list<array> $interfaces @return list<string>
	 */
	public static function items(array $interfaces): array {
		$items = [];
		foreach ($interfaces as $row) {
			array_push($items, ...RawGate::scalarItems($row, self::FIELDS, (string)($row['uuid'] ?? '')));
		}
		return $items;
	}
}
