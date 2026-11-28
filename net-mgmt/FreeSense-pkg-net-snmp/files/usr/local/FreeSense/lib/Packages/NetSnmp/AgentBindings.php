<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

final class AgentBindings {
	public static function choices(DOMDocument $doc): array {
		$rows = [];
		foreach (InterfaceBinding::internalListenerAddresses($doc) as $choice) {
			$rows[] = ['role'=>$choice['role'],'device'=>$choice['device'],'label'=>$choice['label'],
				'transport'=>$choice['family'] === 'ipv4' ? 'udp' : 'udp6','address'=>$choice['address']];
		}
		return $rows;
	}

	public static function normalize(array $rows): array {
		$seen = [];
		foreach ($rows as &$row) {
			$ip = IpLiteral::parse($row['address']);
			$row['address'] = $ip->selector();
			$endpoint = $row['address'].'/'.$row['port'];
			if (isset($seen[$endpoint])) throw new InvalidField('bindings','Choose each listener address and port only once.');
			$seen[$endpoint] = true;
		}
		return $rows;
	}

	public static function resolve(array $rows, array $choices): array {
		$devices = [];
		foreach ($rows as $row) {
			$choice = array_find($choices, static fn(array $c): bool =>
				$c['role'] === $row['role'] && $c['transport'] === $row['transport'] && $c['address'] === $row['address']);
			if ($choice === null) throw new InvalidField('bindings','Review the selected internal interface and its current static address.');
			$devices[$row['role']] = $choice['device'];
		}
		return $devices;
	}
}
