<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use DomainException;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;

final class BindSockets {
	/**
	 * Listening inet and inet6 sockets in sockstat's naming: an unspecified IPv6 address is the dual-stack `46` protocol on `*`.
	 * @return list<array{string,string,int,string,string}> user, command, pid, protocol, local endpoint
	 */
	private static function listeners(NetworkFacts $facts): array {
		$rows = [];
		foreach (['inet', 'inet6'] as $kind) {
			foreach ($facts->sockets($kind) as $socket) {
				if ($socket['listening'] !== true) continue;
				$address = $socket['local']['address'];
				$proto = $kind === 'inet6' && $address === '' ? substr($socket['proto'], 0, -1) . '46' : $socket['proto'];
				$local = ($address === '' ? '*' : ($kind === 'inet6' ? "[$address]" : $address)) . ':' . $socket['local']['port'];
				$rows[] = [$socket['user'], $socket['command'], $socket['pid'], $proto, $local];
			}
		}
		return $rows;
	}

	/** Verify both DNS transports on every approved address. Reject a foreign overlapping wildcard before a change. */
	public static function matches(BindPolicy $policy, ?int $pid, bool $preflight = false, NetworkFacts $facts = new SystemInfo()): bool {
		$expected = [];
		$wildcards = [];
		$port = $policy->general['port'];
		foreach ($policy->listeners as $row) {
			$ipv6 = $row['family'] === 'ipv6';
			$address = ($ipv6 ? '[' . $row['address'] . ']' : $row['address']) . ':' . $port;
			foreach (['udp','tcp'] as $transport) {
				$family = $transport . ($ipv6 ? '6' : '4');
				$expected["$family $address"] = true;
				foreach ([$family, $transport . '46'] as $name) {
					foreach (['*', ($ipv6 ? '[::]' : '0.0.0.0')] as $any) $wildcards["$name $any:$port"] = true;
				}
			}
		}
		$seen = [];
		foreach (self::listeners($facts) as [$user,$command,$owner,$proto,$local]) {
			$key = "$proto $local";
			if ($pid !== null && $owner === $pid) {
				if ($preflight) continue;
				if ($command !== 'named' || $user !== 'bind' || !isset($expected[$key])) return false;
				$seen[$key] = true;
			} elseif (isset($expected[$key]) || isset($wildcards[$key])) {
				if ($preflight) throw new DomainException('Another process already owns a selected BIND listener.');
				return false;
			}
		}
		if ($preflight) return true;
		foreach ($facts->sockets('unix') as $socket) {
			if ($socket['connected'] === false && $socket['pid'] === $pid) return false;
		}
		return $pid !== null && count($seen) === count($expected);
	}
}
