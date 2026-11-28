<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\TextFormat;

/** Check the existing FIB. System owns forwarding, next hops, and the WAN gateway's link-local scope. */
final class TunnelPaths {
	public static function require(DOMDocument $doc, array $prefixes, array $peers, string $wan, array $devices, array $roaming = [],
		NetworkFacts $facts = new SystemInfo(), SystemFacts $system = new SystemInfo()): void {
		if (isset($roaming[6]) || isset($prefixes[6]) || array_any($peers, static fn(array $peer): bool => str_contains($peer['endpoint'] ?? '', ':'))) {
			$static = StaticIpv6::fromDocument($doc) ?? throw new ActivationConflict('Confirm System static IPv6 before activating the tunnel.');
			(new Ipv6Runtime())->verify($static);
		}
		if (isset($prefixes[6]) && $system->sysctlOrNull('net.inet6.ip6.forwarding') !== 1) {
			throw new ActivationConflict('Confirm System IPv6 forwarding before activating the tunnel.');
		}
		foreach ($prefixes as $family=>$cidr) {
			$network = IpLiteral::parse($cidr);
			$af = $family === 4 ? 'inet' : 'inet6';
			foreach ($devices as $name=>$link) {
				if ($name === WireGuardDevice::NAME) continue;
				foreach ($link[$af] as $entry) {
					$address = IpLiteral::parse($entry['address'] . '/' . ($entry['prefix'] ?? ''));
					if ($address === null || $network->overlaps($address)) {
						throw new ActivationConflict('The tunnel prefix overlaps a live interface or its prefix cannot be verified.');
					}
				}
			}
			self::requireFreePrefix($network, $facts->routes($af, 0),
				array_column($devices[WireGuardDevice::NAME][$af] ?? [], 'address'));
		}
		foreach (array_unique(array_column($peers, 'endpoint')) as $endpoint) self::requireRoute($endpoint, $wan, $facts);
	}

	public static function requireFreePrefix(IpLiteral $network, array $routes, array $owned): void {
		foreach ($routes as $row) {
			$destination = $row['destination'] ?? '';
			if (($row['prefix'] ?? null) === 0 || ($row['interface'] ?? '') === WireGuardDevice::NAME) continue;
			$address = is_string($destination) && is_int($row['prefix'] ?? null) ? IpLiteral::parse($destination . '/' . $row['prefix']) : null;
			if ($address !== null && ($row['interface'] ?? '') === 'lo0' && in_array($address->selector(), $owned, true)) continue;
			if ($address === null || $network->overlaps($address)) {
				throw new ActivationConflict('A foreign route conflicts with the WireGuard prefix or cannot be verified.');
			}
		}
	}

	/** Revoke learned tuples outside the confirmed source policy. Valid observations must still route through the WAN. */
	public static function staleLearned(array $peers, array $native, array $sources, string $wan, NetworkFacts $facts = new SystemInfo()): array {
		$stale = [];
		$live = array_column($native, 'endpoint', 'publicKey');
		foreach ($peers as $peer) {
			if (!($peer['dynamic'] ?? false)) continue;
			$endpoint = $live[$peer['publicKey']] ?? null;
			if ($endpoint === null) continue;
			if (preg_match('/\A(?:\[([0-9A-Fa-f:]+)\]|([0-9.]+)):([1-9][0-9]{0,4})\z/', $endpoint, $parts) !== 1
				|| (int)$parts[3] > 65535 || !TextFormat::RoutedHost->accepts($host = $parts[1] ?: $parts[2])) {
				throw new ActivationConflict('The learned WireGuard endpoint is unavailable as a routed IP address.');
			}
			$address = IpLiteral::parse($host);
			$permits = $sources[$address->version()] ?? [];
			if (array_any($permits, static fn(string $source): bool => $source === 'any' || $address->overlaps(IpLiteral::parse($source)))) {
				self::requireRoute($host, $wan, $facts);
			} else {
				$stale[$peer['publicKey']] = true;
			}
		}
		return $stale;
	}

	/** The kernel's most specific usable route to the host must leave through the device and must not reject or blackhole it. */
	public static function requireRoute(string $host, string $device, NetworkFacts $facts = new SystemInfo()): void {
		$host = explode('%', $host, 2)[0];
		$af = str_contains($host, ':') ? 'inet6' : 'inet';
		$best = -1;
		$chosen = [];
		try {
			$routes = $facts->routes($af);
		} catch (\RuntimeException) {
			$routes = [];
		}
		foreach ($routes as $row) {
			$prefix = $row['prefix'] ?? null;
			if (!is_string($row['destination'] ?? null) || !is_int($prefix) || !is_array($row['flags'] ?? null) || !in_array('U', $row['flags'], true)
				|| !IpDefaultRoute::covers($row['destination'], $prefix, $host)) {
				continue;
			}
			if ($prefix > $best) {
				$best = $prefix;
				$chosen = [];
			}
			if ($prefix === $best) {
				$chosen[] = $row;
			}
		}
		if ($chosen === [] || array_any($chosen, static fn(array $row): bool => ($row['interface'] ?? null) !== $device || array_intersect(['R', 'B'], $row['flags']) !== [])) {
			throw new ActivationConflict('A WireGuard endpoint or allowed host uses an unexpected route.');
		}
	}
}
