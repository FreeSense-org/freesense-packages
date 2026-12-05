<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use DomainException;
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemInfo};
use FreeSense\System\ProcessLookup;
use RuntimeException;

final class ProxySockets {
	/** The trapper workers inherit the listener. Count an address once even when several processes hold it. */
	public static function inspect(ProxyPolicy $policy, ?int $pid, bool $preflight = false, ProcessFacts $processes = new SystemInfo(),
		NetworkFacts $network = new SystemInfo()): bool {
		$owners = [];
		if ($pid !== null) {
			try {
				$found = (new ProcessLookup($processes))->find(['ppid' => $pid, 'user' => 'zabbix', 'comm' => 'zabbix_proxy']);
			} catch (RuntimeException) {
				throw new RuntimeException('Cannot inspect the Zabbix proxy worker tree.');
			}
			$children = array_column($found,'pid');
			// The configuration syncer, data sender and housekeeper run beside the trappers; a proxy with no workers has not started.
			if (!$preflight && $children === []) return false;
			$owners = array_fill_keys([$pid,...$children],true);
		}
		try {
			$sockets = [...$network->sockets('inet'),...$network->sockets('inet6')];
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect the Zabbix proxy listeners.');
		}
		return self::matchSockets($policy,$owners,$sockets,$preflight);
	}

	/**
	 * Match the listening TCP sockets (user, pid, proto, local address and port) against the approved listeners. A wildcard IPv6 socket may
	 * also accept IPv4, so it is checked as the dual-stack tcp46 protocol as well. With no trapper workers nothing may listen.
	 * @param array<int,true> $owners pids of the proxy and its workers
	 * @param list<array<string,mixed>> $sockets
	 */
	public static function matchSockets(ProxyPolicy $policy, array $owners, array $sockets, bool $preflight): bool {
		$expected = $overlaps = $seen = [];
		$port = $policy->settings['listenPort'];
		foreach ($policy->listeners as $listener) {
			$isV6 = $listener['family'] === 'ipv6';
			$protocol = $isV6 ? 'tcp6' : 'tcp4';
			$address = $isV6 ? '['.$listener['address'].']' : $listener['address'];
			$expected["$protocol $address:$port"] = true;
			foreach ([$protocol,'tcp46'] as $candidate) {
				foreach ([$address,'*',($isV6 ? '[::]' : '0.0.0.0')] as $host) $overlaps["$candidate $host:$port"] = true;
			}
			$overlaps["tcp46 [::]:$port"] = true;
			$overlaps["tcp46 0.0.0.0:$port"] = true;
		}
		foreach ($sockets as $socket) {
			if ($socket['listening'] !== true) continue;
			$v6 = str_ends_with($socket['proto'],'6');
			$wildcard = $socket['local']['address'] === '';
			$host = $wildcard ? '*' : ($v6 ? '['.$socket['local']['address'].']' : $socket['local']['address']);
			$pid = $socket['pid'];
			$protocols = $v6 && $wildcard ? [$socket['proto'],substr($socket['proto'],0,-1).'46'] : [$socket['proto']];
			foreach ($protocols as $protocol) {
				$key = "$protocol $host:".($socket['local']['port'] === 0 ? '*' : $socket['local']['port']);
				if (isset($owners[$pid])) {
					if ($socket['user'] !== 'zabbix') throw new RuntimeException('The Zabbix proxy listener has the wrong owner.');
					if ($preflight) continue;
					if (!isset($expected[$key])) return false;
					$seen[$key] = true;
				} elseif (isset($overlaps[$key])) {
					if ($preflight) throw new DomainException('Another process owns a selected Zabbix proxy listener.');
					return false;
				}
			}
		}
		return $preflight || ($owners !== [] && count($expected) === count($seen));
	}
}
