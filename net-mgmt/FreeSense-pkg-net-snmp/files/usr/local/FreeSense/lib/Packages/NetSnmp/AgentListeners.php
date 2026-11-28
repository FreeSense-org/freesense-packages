<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use DomainException;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\ListenerAddresses;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

final class AgentListeners {
	public static function listing(AgentPolicy $policy):array {
		return array_map(static fn(array $row):array=>$row+['device'=>$policy->devices[$row['role']]],$policy->general['bindings']);
	}

	public static function requireAddresses(AgentPolicy $policy,InterfaceSnapshot $snapshot):void {
		ListenerAddresses::requireReady($snapshot,self::listing($policy),'SNMP');
	}

	/**
	 * Listening inet and inet6 sockets as [user, command, pid, proto, "address:port"] with bracketed IPv6 addresses.
	 * A wildcard IPv6 socket can also accept IPv4 and is listed a second time under the dual-stack protocol (udp46).
	 */
	private static function inet(NetworkFacts $facts):array {
		try {
			$sockets=[...$facts->sockets('inet'),...$facts->sockets('inet6')];
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect the native SNMP listener owners.');
		}
		$rows=[];
		foreach ($sockets as $socket) {
			if ($socket['listening']!==true) continue;
			$v6=str_ends_with($socket['proto'],'6');
			$address=$socket['local']['address'];
			$local=($address===''?'*':($v6?'['.$address.']':$address)).':'.($socket['local']['port']===0?'*':$socket['local']['port']);
			$rows[]=[$socket['user'],$socket['command'],$socket['pid'],$socket['proto'],$local];
			if ($v6 && $address==='') $rows[]=[$socket['user'],$socket['command'],$socket['pid'],substr($socket['proto'],0,-1).'46',$local];
		}
		return $rows;
	}

	/** Pids that own a listening UNIX socket. */
	private static function unixOwners(NetworkFacts $facts):array {
		try {
			$sockets=$facts->sockets('unix');
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect the native SNMP listener owners.');
		}
		return array_column(array_filter($sockets,static fn(array $row):bool=>($row['connected']??false)!==true),'pid');
	}

	/** A PID of null checks for conflicts before binding. When supplied, verify its complete listener set. */
	public static function match(AgentPolicy $policy,?int $pid,bool $exclusive,bool $checkOwned=true,NetworkFacts $facts=new SystemInfo()):bool {
		$expected=[];
		foreach ($policy->general['bindings'] as $row) {
			$proto=$row['transport']==='udp'?'udp4':'udp6';
			$address=$proto==='udp4'?$row['address']:'['.$row['address'].']';
			$expected[$proto.' '.$address.':'.$row['port']]=true;
		}
		$observed=[];
		foreach (self::inet($facts) as [$user,$command,$owner,$proto,$local]) {
			$key=$proto.' '.$local;
			if ($pid!==null && $owner===$pid) {
				if (!$checkOwned) continue;
				if ($user!=='nobody' || $command!=='snmpd' || !isset($expected[$key]) || isset($observed[$key])) return false;
				$observed[$key]=true;
			} elseif ($exclusive && str_starts_with($proto,'udp')) {
				foreach ($policy->general['bindings'] as $binding) {
					$family=$binding['transport']==='udp'?'udp4':'udp6';
					if ($proto!==$family && $proto!=='udp46') continue;
					$p=$binding['port'];
					if (isset($expected[$key]) || in_array($local,['*:'.$p,'0.0.0.0:'.$p,'[::]:'.$p],true)) {
						throw new DomainException('Another process already uses an approved SNMP listener.');
					}
				}
			}
		}
		if ($pid===null || !$checkOwned) return true;
		if (in_array($pid,self::unixOwners($facts),true)) return false;
		return count($observed)===count($expected);
	}
}

