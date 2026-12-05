<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use DOMXPath;

/**
 * Pass lists and the home net: the addresses a list stands for, from its own entries and the switches of the 1.2 pass list
 * (local networks, WAN addresses, gateways, DNS servers, virtual IPs). Reads the configuration only; dynamic addresses (DHCP WAN,
 * VPN peers) are not known here and are added by the helper from the running system when it exists.
 */
final class Lists {
	/** The switches of the built-in `default` pass list: everything on. */
	public const array DEFAULT = ['localnets' => true, 'wanips' => true, 'wangateips' => true, 'wandnsips' => true, 'vips' => true, 'vpnips' => false];

	/** Canonical addresses and networks of a list record (null: the default list). @return list<string> */
	public static function addresses(DOMDocument $doc, ?array $list): array {
		$flags = $list === null ? self::DEFAULT : array_intersect_key($list, self::DEFAULT);
		$found = $list['addresses'] ?? [];
		$path = new DOMXPath($doc);
		$text = static function (string $query) use ($path): array {
			$values = [];
			foreach ($path->query($query) ?: [] as $node) $values[] = trim($node->textContent);
			return $values;
		};
		if ($flags['localnets'] ?? false) {
			foreach ($path->query('/freesense/interfaces/*') ?: [] as $interface) {
				$ip = trim((string)$path->evaluate('string(ipaddr)', $interface));
				$prefix = trim((string)$path->evaluate('string(subnet)', $interface));
				if (self::literal($ip) !== null && ctype_digit($prefix)) $found[] = self::network($ip, (int)$prefix);
			}
		}
		if ($flags['wanips'] ?? false) {
			foreach ($text('/freesense/interfaces/wan/ipaddr') as $ip) if (self::literal($ip) !== null) $found[] = $ip;
			foreach ($text('/freesense/interfaces/wan/ipaddrv6') as $ip) if (self::literal($ip) !== null) $found[] = $ip;
		}
		if ($flags['wangateips'] ?? false) {
			foreach ($text('/freesense/gateways/gateway_item/gateway') as $ip) if (self::literal($ip) !== null) $found[] = $ip;
		}
		if ($flags['wandnsips'] ?? false) {
			foreach ($text('/freesense/system/dnsserver') as $ip) if (self::literal($ip) !== null) $found[] = $ip;
		}
		if ($flags['vips'] ?? false) {
			foreach ($text('/freesense/virtualip/vip/subnet') as $ip) if (self::literal($ip) !== null) $found[] = $ip;
		}
		$canonical = [];
		foreach ($found as $address) {
			$value = Text::address((string)$address);
			if ($value !== null) $canonical[$value] = true;
		}
		return array_keys($canonical);
	}

	private static function literal(string $ip): ?string {
		return filter_var($ip, FILTER_VALIDATE_IP) === false ? null : $ip;
	}

	/** The network of an IPv4 or IPv6 address with a prefix length, as `network/prefix`. */
	public static function network(string $ip, int $prefix): string {
		$packed = inet_pton($ip);
		if ($packed === false || $prefix < 0 || $prefix > 8 * strlen($packed)) return $ip;
		$mask = '';
		for ($byte = 0; $byte < strlen($packed); $byte++) {
			$bits = max(0, min(8, $prefix - 8 * $byte));
			$mask .= chr((0xFF << (8 - $bits)) & 0xFF);
		}
		return inet_ntop($packed & $mask) . '/' . $prefix;
	}

	/** Whether an address (one literal) is inside any of the networks or equal to a host. */
	public static function covered(string $address, array $entries): bool {
		$packed = inet_pton($address);
		if ($packed === false) return false;
		foreach ($entries as $entry) {
			[$host, $prefix] = array_pad(explode('/', (string)$entry, 2), 2, null);
			$other = inet_pton($host);
			if ($other === false || strlen($other) !== strlen($packed)) continue;
			$bits = $prefix === null ? 8 * strlen($packed) : (int)$prefix;
			$mask = '';
			for ($byte = 0; $byte < strlen($packed); $byte++) {
				$mask .= chr((0xFF << (8 - max(0, min(8, $bits - 8 * $byte)))) & 0xFF);
			}
			if (($packed & $mask) === ($other & $mask)) return true;
		}
		return false;
	}
}
