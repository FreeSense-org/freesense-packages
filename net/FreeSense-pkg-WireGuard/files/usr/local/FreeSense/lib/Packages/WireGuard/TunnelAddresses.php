<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Numeric, connected tunnel addresses and exclusive peer hosts. */
final class TunnelAddresses {
	public static function canonical(string $literal): string {
		[$address, $prefix] = array_pad(explode('/', $literal, 2), 2, null);
		$host = inet_ntop(inet_pton($address));
		return $prefix === null ? $host : "$host/$prefix";
	}

	public static function prefixes(array $tunnel): array {
		$result = [];
		foreach (['address','additionalAddress'] as $field) {
			if (!isset($tunnel[$field])) continue;
			$cidr = $tunnel[$field];
			$family = IpLiteral::parse($cidr)->version();
			if (isset($result[$family])) throw new InvalidField($field, 'Choose one connected address per IP family.');
			$result[$family] = $cidr;
		}
		ksort($result);
		return $result;
	}

	/** Ignore kernel link-local addresses. Every routed address and prefix must match on this exclusively owned clone. */
	public static function ready(array $device, array $prefixes): bool {
		foreach ([4=>'inet',6=>'inet6'] as $family=>$af) {
			$actual = [];
			foreach ($device[$af] ?? [] as $row) {
				if ($family === 6 && ($row['scope'] ?? '') === 'link') continue;
				if (($row['flags'] ?? []) !== [] || $row['prefix'] === null) return false;
				$actual[] = self::canonical($row['address'] . '/' . $row['prefix']);
			}
			if ($actual !== (isset($prefixes[$family]) ? [$prefixes[$family]] : [])) return false;
		}
		return true;
	}

	public static function endpoint(string $host, int $port): string {
		return str_contains($host, ':') ? "[$host]:$port" : "$host:$port";
	}

	/** Site selectors use an exact non-host CIDR; connected hosts retain their explicit /32 or /128. */
	public static function isSite(IpLiteral $ip): bool {
		return $ip->prefix !== null && $ip->prefix < ($ip->version() === 4 ? 32 : 128);
	}

	/** Each site may use only a transit host of the same peer and address family. */
	public static function sites(array $peers): array {
		$result = [];
		foreach ($peers as $peer) {
			$hosts = $sites = [];
			foreach ($peer['allowedIps'] as $cidr) {
				$ip = IpLiteral::parse($cidr);
				if (self::isSite($ip)) {
					if (isset($sites[$cidr])) throw new InvalidField('allowedIps', 'Do not repeat a site prefix.');
					$sites[$cidr] = $ip->version();
				} else $hosts[$ip->version()][] = $ip->selector();
			}
			foreach ($sites as $cidr=>$family) {
				if (!isset($hosts[$family])) throw new InvalidField('allowedIps', 'Include a connected transit host on the same peer for each site address family.');
				if (isset($result[$cidr])) throw new InvalidField('allowedIps', 'A site prefix must belong to one peer.');
				$result[$cidr] = $hosts[$family];
			}
		}
		return $result;
	}

	public static function requireSites(array $peers, array $prefixes): void {
		$sites = self::sites($peers);
		if (!$sites) return;
		$local = array_map(IpLiteral::parse(...), $prefixes);
		foreach (array_column($peers, 'endpoint') as $endpoint) {
			if (($ip = IpLiteral::parse($endpoint)) !== null) $local[] = $ip;
		}
		$ranges = [];
		foreach (array_keys($sites) as $cidr) {
			$site = IpLiteral::parse($cidr);
			if (array_any($local, static fn(IpLiteral $link): bool => $site->overlaps($link))) {
				throw new InvalidField('allowedIps', 'A site prefix overlaps a connected tunnel network or a peer endpoint.');
			}
			$ranges[$site->version()][] = $site;
		}
		foreach ($ranges as $family) {
			// Aligned CIDRs sorted by network address are either disjoint or adjacent to an overlapping range.
			usort($family, static fn(IpLiteral $a, IpLiteral $b): int =>
				strcmp(inet_pton(explode('/', $a->selector())[0]), inet_pton(explode('/', $b->selector())[0])) ?: $a->prefix <=> $b->prefix);
			$previous = null;
			foreach ($family as $site) {
				if ($previous?->overlaps($site)) throw new InvalidField('allowedIps', 'Site prefixes must be disjoint across all peers.');
				$previous = $site;
			}
		}
	}

	public static function requirePeer(array $prefixes, array $peer, array &$owned): void {
		$endpoint = IpLiteral::parse($peer['endpoint'] ?? '');
		if ($endpoint !== null && isset($prefixes[$endpoint->version()]) && $endpoint->overlaps(IpLiteral::parse($prefixes[$endpoint->version()]))) {
			throw new InvalidField('endpoint', 'A peer endpoint must be reachable outside the tunnel.');
		}
		foreach ($peer['allowedIps'] as $allowed) {
			$ip = IpLiteral::parse($allowed);
			if (self::isSite($ip)) continue;
			$host = $ip->selector();
			$prefix = $prefixes[$ip->version()] ?? null;
			if ($prefix === null || !$ip->overlaps(IpLiteral::parse($prefix)) || isset($owned[$host])) {
				throw new InvalidField('allowedIps', 'Select exclusive peer hosts on a connected tunnel prefix.');
			}
			$networkBits = explode('/', $prefix, 2)[1];
			try {
				if ($ip->version() === 4) {
					LanAddress::parse("$host/$networkBits");
				} elseif (IpLiteral::parse("$host/$networkBits")->isNetwork()) {
					throw new InvalidArgumentException();
				}
			} catch (InvalidArgumentException) {
				throw new InvalidField('allowedIps', 'Choose a usable host on the tunnel prefix.');
			}
			$owned[$host] = true;
		}
	}
}
