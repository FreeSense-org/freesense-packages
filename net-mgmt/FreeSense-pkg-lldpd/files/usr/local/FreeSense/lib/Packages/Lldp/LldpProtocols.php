<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use FreeSense\Validation\InvalidField;

/** The stock daemon distinguishes CDP version negotiation with repeated option letters. */
final class LldpProtocols {
	private const array SWITCHES = [
		'lldp_proto' => ['disabled' => '-ll', 'passive' => '', 'active' => '-l'],
		'cdp_proto' => ['disabled' => '', 'passive' => '-c', 'passive_v2_only' => '-cccc',
			'active_v1_passive_v2' => '-cc', 'active_v2_passive_v1' => '-ccc', 'active_v2_only' => '-ccccc'],
		'edp_proto' => ['disabled' => '', 'passive' => '-e', 'active' => '-ee'],
		'fdp_proto' => ['disabled' => '', 'passive' => '-f', 'active' => '-ff'],
		'ndp_proto' => ['disabled' => '', 'passive' => '-s', 'active' => '-ss'],
	];

	public static function arguments(array $fields): array {
		$result = [];
		foreach (self::SWITCHES as $field => $options) {
			$mode = $fields[$field];
			if ($fields['receiveonly'] && str_starts_with($mode, 'active')) {
				throw new InvalidField($field, 'Select a passive protocol mode or disable it in receive-only mode.');
			}
			if ($options[$mode] !== '') $result[] = $options[$mode];
		}
		return $result;
	}
}
