<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

/** Generate only complete authoritative BIND directives from validated policy records. */
final class BindConfiguration {
	public static function files(BindPolicy $policy): array {
		$port = $policy->general['port'];
		$addresses = ['ipv4' => [], 'ipv6' => []];
		foreach ($policy->listeners as $row) $addresses[$row['family']][] = $row['address'];
		$aclLines = [];
		foreach ($policy->acls as $acl) {
			$sources = array_column($acl['entries'], 'source');
			$aclLines[] = 'acl "fs_' . $acl['id'] . '" { ' . self::items($sources) . ' };';
		}
		$clients = [];
		$views = [];
		$files = [];
		foreach ($policy->views as $view) {
			$matches = array_map(static fn(string $id): string => '"fs_' . $id . '"', $view['matchAcls']);
			foreach ($matches as $item) $clients[$item] = true;
			$views[] = 'view "fs_' . $view['id'] . '" IN {';
			$views[] = ' match-clients { ' . self::items($matches) . ' };';
			foreach ($policy->zones as $zone) {
				if (!$zone['enabled'] || !in_array($view['id'], $zone['views'], true)) continue;
				$file = 'zone-' . $zone['id'] . '.db';
				$files[$file] ??= self::zone($zone);
				$views[] = ' zone "' . $zone['name'] . '" IN { type primary; file "/' . $file . '"; allow-update { none; }; };';
			}
			$views[] = '};';
		}
		$options = [
			'options {', ' directory "/work";', ' pid-file "/work/named.pid";', ' session-keyfile none;',
			" listen-on port $port { " . self::items($addresses['ipv4']) . ' };',
			" listen-on-v6 port $port { " . self::items($addresses['ipv6']) . ' };',
			' recursion no;', ' dnssec-validation no;', ' empty-zones-enable no;', ' notify no;',
			' allow-recursion { none; };', ' allow-query-cache { none; };', ' allow-transfer { none; };',
			' allow-query { ' . self::items(array_keys($clients)) . ' };', ' hostname none;', ' server-id none;',
		];
		if ($policy->general['hideVersion']) $options[] = ' version none;';
		$options[] = '};';
		// With explicit views, unmatched IN clients must reach a closed policy.
		$views[] = 'view "fs_denied" IN { match-clients { any; }; allow-query { none; }; };';
		$files['named.conf'] = implode("\n", [...$aclLines, ...$options, 'controls {};', ...$views]) . "\n";
		return $files;
	}

	private static function items(array $items): string {
		return $items ? implode('; ', $items) . ';' : 'none;';
	}

	private static function zone(array $zone): string {
		$ns = $zone['nameserver'] . '.';
		$lines = ['$ORIGIN ' . $zone['name'] . '.', '$TTL ' . $zone['ttl'],
			'@ IN SOA ' . $ns . ' ' . $zone['mailbox'] . '. ( ' . implode(' ', [
				$zone['serial'], $zone['refresh'], $zone['retry'], $zone['expire'], $zone['minimum'],
			]) . ' )', '@ IN NS ' . $ns];
		if (($base = $zone['baseAddress'] ?? '') !== '') {
			$lines[] = '@ IN ' . (str_contains($base, ':') ? 'AAAA ' : 'A ') . $base;
		}
		foreach ($zone['records'] as $record) {
			$value = match ($record['type']) {
				'A', 'AAAA' => $record['value'],
				'CNAME', 'NS' => $record['value'] . '.',
				'MX' => $record['priority'] . ' ' . $record['value'] . '.',
				// One DNS character-string. Decimal escapes preserve every validated UTF-8 byte.
				'TXT' => '"' . implode('', array_map(static fn(int $byte): string => sprintf('\\%03d', $byte), unpack('C*', $record['value']))) . '"',
			};
			$lines[] = $record['owner'] . ' IN ' . $record['type'] . ' ' . $value;
		}
		return implode("\n", $lines) . "\n";
	}
}
