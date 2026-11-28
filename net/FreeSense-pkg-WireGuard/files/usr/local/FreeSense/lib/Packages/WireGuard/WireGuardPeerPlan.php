<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

/** When another peer changes, leave verified native peer sessions intact. */
final readonly class WireGuardPeerPlan {
	private function __construct(public array $arguments, public array $keyVersions) {}

	public static function matches(?array $native, array $peer): bool {
		return $native !== null && (($peer['dynamic'] ?? false) || $native['endpoint'] === TunnelAddresses::endpoint($peer['endpoint'], $peer['endpointPort']))
			&& $native['keepalive'] === $peer['keepalive'] && count($native['allowed']) === count($peer['allowedIps'])
			&& !array_diff($native['allowed'], $peer['allowedIps']);
	}

	public static function forPeers(array $installed, array $peers, array $pskPaths, array $previousVersions, array $stale = []): self {
		$arguments = $versions = [];
		foreach (array_diff(array_keys($installed), array_column($peers, 'publicKey')) as $retired) {
			array_push($arguments, 'peer', $retired, 'remove');
		}
		foreach ($peers as $peer) {
			$key = $peer['publicKey'];
			$path = $pskPaths[$peer['id']] ?? '/dev/null';
			// IdentityStore installs every changed secret under a new immutable private file reference.
			$dynamic = $peer['dynamic'] ?? false;
			$version = $versions[$key] = hash('sha256', $dynamic ? "dynamic\n" . $path : $path);
			if (!isset($stale[$key]) && ($previousVersions[$key] ?? null) === $version && self::matches($installed[$key] ?? null, $peer)) {
				continue;
			}
			if ($dynamic && array_key_exists($key, $installed) && (isset($stale[$key]) || ($previousVersions[$key] ?? null) !== $version)) {
				// An endpoint cannot be cleared in place. Retire the old fixed tuple or replaced identity of this peer alone.
				array_push($arguments, 'peer', $key, 'remove');
			}
			array_push($arguments, 'peer', $key, 'preshared-key', $path);
			if (!$dynamic) array_push($arguments, 'endpoint', TunnelAddresses::endpoint($peer['endpoint'], $peer['endpointPort']));
			array_push($arguments, 'allowed-ips', implode(',', $peer['allowedIps']), 'persistent-keepalive', (string)$peer['keepalive']);
		}
		return new self($arguments, $versions);
	}
}
