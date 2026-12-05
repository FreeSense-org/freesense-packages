<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DomainException;
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemInfo};
use FreeSense\System\ProcessLookup;
use RuntimeException;

final class AgentSockets {
	/** Each passive worker inherits the listener. Count an address once even when several processes hold it. */
	public static function inspect(AgentPolicy $policy, ?int $pid, bool $preflight = false, ProcessFacts $processes = new SystemInfo(),
		NetworkFacts $network = new SystemInfo()): bool {
		$owners = [];
		if ($pid !== null) {
			try {
				$found = (new ProcessLookup($processes))->find(['ppid' => $pid, 'user' => 'zabbix', 'comm' => 'zabbix_agentd']);
			} catch (RuntimeException) {
				throw new RuntimeException('Cannot inspect the Zabbix worker tree.');
			}
			$children = array_column($found,'pid');
			// Each ServerActive entry adds its own active-check worker beside the collector and the passive workers.
			$expected = 1 + $policy->settings['startAgents'];
			if (!$preflight && ($policy->settings['serverActive'] ? count($children) < $expected : count($children) !== $expected)) return false;
			$owners = array_fill_keys([$pid,...$children],true);
		}
		try {
			$sockets = [...$network->sockets('inet'),...$network->sockets('inet6')];
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect the passive agent listeners.');
		}
		return self::matchSockets($policy,$owners,$sockets,$preflight);
	}

	/**
	 * Match the listening TCP sockets of the helper (user, pid, proto, local address and port) against the approved listeners.
	 * A wildcard IPv6 socket may also accept IPv4, so it is checked as the dual-stack tcp46 protocol as well.
	 * @param array<int,true> $owners pids of the agent and its workers
	 * @param list<array<string,mixed>> $sockets
	 */
	public static function matchSockets(AgentPolicy $policy, array $owners, array $sockets, bool $preflight): bool {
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
			$user = $socket['user'];
			$pid = $socket['pid'];
			$protocols = $v6 && $wildcard ? [$socket['proto'],substr($socket['proto'],0,-1).'46'] : [$socket['proto']];
			foreach ($protocols as $protocol) {
				$key = "$protocol $host:".($socket['local']['port'] === 0 ? '*' : $socket['local']['port']);
				if (isset($owners[$pid])) {
					if ($user !== 'zabbix') throw new RuntimeException('The passive agent listener has the wrong owner.');
					if ($preflight) continue;
					if (!isset($expected[$key])) return false;
					$seen[$key] = true;
				} elseif (isset($overlaps[$key])) {
					if ($preflight) throw new DomainException('Another process owns a selected passive agent listener.');
					return false;
				}
			}
		}
		return $preflight || ($owners !== [] && count($expected) === count($seen));
	}
}
