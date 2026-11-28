<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Dns\LocalAddressLookup;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Translate configured names into authorized numeric kernel tuples. Runtime observations never change the saved peer. */
final readonly class EndpointResolution {
	private function __construct(public array $peers, public array $observations) {}

	public static function names(array $peers): array {
		return array_values(array_unique(array_column(array_filter($peers, TunnelCatalog::isNamed(...)), 'endpoint')));
	}

	/** Recheck the saved address scopes, the current confirmed filter, and the live path for each proposed tuple. */
	public static function resolve(DOMDocument $doc, array $tunnel, array $peers, TunnelPermits $permits, array $devices,
		string $wan, array $prefixes, array $sites, array $previous): self {
		return self::plan($tunnel, $peers, LocalAddressLookup::query(self::names($peers)),
			$previous,
			static function (array $peer, string $address) use ($doc,$tunnel,$wan,$prefixes,$sites,$permits,$devices): bool {
				$host = IpLiteral::parse($address);
				foreach ([...array_values($prefixes), ...array_keys($sites)] as $prefix) {
					if ($host->overlaps(IpLiteral::parse($prefix))) return false;
				}
				foreach ($devices as $name=>$device) {
					foreach ($device[$host->version() === 4 ? 'inet' : 'inet6'] as $link) {
						if ($link['address'] === $address) return false;
						$network = IpLiteral::parse($link['address'] . '/' . ($link['prefix'] ?? ''));
						if ($name !== $wan && $network !== null && $host->overlaps($network)) return false;
					}
				}
				try {
					if ($host->version() === 6 && StaticIpv6::fromDocument($doc) === null) return false;
					$permits->require($doc, $tunnel, [array_replace($peer,['endpoint'=>$address])], $devices);
					TunnelPaths::requireRoute($address, $wan);
					return true;
				} catch (\DomainException | \InvalidArgumentException | RuntimeException) {
					return false;
				}
			}, time());
	}

	public static function plan(array $tunnel, array $peers, array $answers, array $previous, callable $permit, int $now): self {
		$effective = $observations = [];
		foreach ($peers as $peer) {
			if (!TunnelCatalog::isNamed($peer)) {
				$effective[] = $peer;
				continue;
			}
			$name = $peer['endpoint'];
			$id = $peer['id'];
			$binding = hash('sha256', json_encode([$tunnel['id'], $tunnel['publicKey'], $tunnel['role'], $tunnel['listenPort'],
				$id, $peer['publicKey'], $name, $peer['endpointPort']], JSON_THROW_ON_ERROR));
			$last = ($previous[$id]['binding'] ?? null) === $binding ? $previous[$id]['address'] : null;
			$family = $answers[$name] ?? [];
			$candidates = [...($family[4] ?? []), ...($family[6] ?? [])];
			if (in_array($last, $candidates, true)) $candidates = [$last, ...array_diff($candidates, [$last])];
			$unavailable = ($family[4] ?? null) === null || ($family[6] ?? null) === null;
			$state = $candidates ? 'Outside approved policy' : ($unavailable ? 'Resolver unavailable' : 'No address');
			$address = null;
			foreach ($candidates as $candidate) {
				if (TextFormat::RoutedHost->accepts($candidate) && $permit($peer, $candidate)) {
					$address = $candidate;
					$state = $last !== null && $last !== $candidate ? 'Address changed' : 'Current';
					break;
				}
			}
			// Keep a previous tuple only when its own address family lacked a definitive answer.
			if ($address === null && is_string($last) && TextFormat::RoutedHost->accepts($last) && !in_array($last, $candidates, true)
				&& ($family[str_contains($last, ':') ? 6 : 4] ?? null) === null && $permit($peer, $last)) {
				$address = $last;
				$state = 'Retained after lookup failure';
			}
			$observations[$id] = ['binding'=>$binding, 'publicKey'=>$peer['publicKey'], 'description'=>$peer['description'], 'name'=>$name,
				'address'=>$address, 'answers'=>[...array_slice($family[4] ?? [],0,4), ...array_slice($family[6] ?? [],0,4)], 'state'=>$state, 'checkedAt'=>$now];
			if ($address !== null) $effective[] = array_replace($peer, ['endpoint'=>$address]);
		}
		return new self($effective, $observations);
	}

	/** A timer may only maintain the generation the operator last confirmed. */
	public static function due(?array $receipt, string $revision, int $now): bool {
		return $receipt !== null && $receipt['revision'] === $revision && $receipt['interval'] > 0
			&& ($receipt['checkedAt'] > $now || $now - $receipt['checkedAt'] >= $receipt['interval']);
	}

	public static function publicRows(array $observations): array {
		return array_values(array_map(static fn(array $row): array => array_intersect_key($row,
			array_flip(['description','name','address','answers','state','checkedAt'])), $observations));
	}
}
