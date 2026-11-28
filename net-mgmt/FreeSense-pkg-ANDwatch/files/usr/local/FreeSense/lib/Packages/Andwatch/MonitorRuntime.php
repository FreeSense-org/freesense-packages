<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

final class MonitorRuntime {
	public const string DATA='/var/db/freesense-andwatch';
	public const string RUN='/var/run/freesense-andwatch';

	/**
	 * The ANDwatch BPF descriptors: pid, interface-name, immediate, direction ("bidirectional" for both directions) and promiscuous.
	 * Decoded from the flag letters of the helper row: p promiscuous, i immediate, the fourth letter is the direction (s both, o out, - in).
	 */
	public static function captureDevices(NetworkFacts $facts=new SystemInfo()):array {
		try {
			$rows=$facts->bpf();
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot inspect ANDwatch capture devices.');
		}
		$monitors=[];
		foreach ($rows as $row) {
			$flags=$row['flags']??null;
			if (!is_array($row) || !is_string($row['command']??null) || !is_int($row['pid']??null) || !is_string($row['interface']??null)
				|| !is_string($flags) || strlen($flags)!==7) throw new RuntimeException('Invalid BPF capture row.');
			if ($row['command']==='andwatchd') $monitors[]=['process'=>$row['command'],'pid'=>$row['pid'],'interface-name'=>$row['interface'],
				'immediate'=>$flags[1]==='i','promiscuous'=>$flags[0]==='p','direction'=>match($flags[3]){'s'=>'bidirectional','o'=>'outgoing',default=>'incoming'}];
		}
		return $monitors;
	}

	private static function targets(?MonitorPolicy $policy):array {
		$target=[];
		if ($policy?->enabled) foreach ($policy->rows() as $row) {
			$role=$row['role'];
			$device=$policy->bindings[$role];
			$target[$device]=new MonitorWorker(MonitorPolicy::restore(true,[$row],[$role=>$device]));
		}
		return $target;
	}

	private static function owned():array {
		$owned=[];
		foreach (array_diff(scandir(self::RUN),['.','..','service.lock']) as $name) {
			$device=substr($name,8);
			if (!str_starts_with($name,'monitor-') || !InterfaceBinding::validDevice($device)) throw new RuntimeException('Unknown ANDwatch worker directory.');
			$dir=self::RUN.'/'.$name;
			PrivateServiceState::requireDirectory($dir);
			$entries=array_diff(scandir($dir),['.','..']);
			if (!$entries) continue;
			if (array_diff($entries,['intent.json','child.pid'])) throw new RuntimeException('Unknown ANDwatch worker files.');
			$bytes=PrivateFile::read($dir.'/intent.json',32768)??throw new RuntimeException('Unconfirmed ANDwatch worker directory.');
			$policy=MonitorApproval::decode(json_decode($bytes,true,flags:JSON_THROW_ON_ERROR));
			$worker=new MonitorWorker($policy);
			if ($worker->device!==$device) throw new RuntimeException('ANDwatch worker directory binding changed.');
			$owned[$device]=$worker;
		}
		return $owned;
	}

	private static function inspect(array $owned,array $targets,bool $checkConflicts):array {
		$pids=[];
		foreach ($owned as $device=>$worker) $pids[$device]=$worker->pid();
		$captures=self::captureDevices();
		if ($checkConflicts) foreach ($captures as $row) {
			$device=$row['interface-name'];
			if (isset($targets[$device]) && ($pids[$device]??null)!==$row['pid']) {
				throw new RuntimeException('Another ANDwatch monitor already owns the selected device.');
			}
		}
		return [$pids,$captures];
	}

	private static function matches(MonitorWorker $a,MonitorWorker $b):bool {
		return MonitorApproval::record($a->policy)===MonitorApproval::record($b->policy);
	}

	private static function observed(array $target,bool $checkConflicts=false):array {
		$owned=self::owned();
		if (!$owned) return [];
		[$pids,$captures]=self::inspect($owned,$target,$checkConflicts);
		if (!array_filter($pids)) return [];
		if (count($target)!==count($owned)) throw new RuntimeException('The active monitor count differs from its approval.');
		$result=[];
		foreach ($target as $device=>$worker) {
			if (!isset($pids[$device]) || !self::matches($worker,$owned[$device]) || !$worker->captures($pids[$device],$captures)) {
				throw new RuntimeException('An active monitor differs from its approved device, database or options.');
			}
			$result[]=['role'=>$worker->role,'device'=>$device];
		}
		return $result;
	}

	public function observe(?MonitorPolicy $policy):array {
		if (!file_exists(self::RUN) && !is_link(self::RUN)) return [];
		return (new PrivateServiceState(self::RUN))->exclusive(static fn():array=>self::observed(self::targets($policy)));
	}

	public function reconcile(?MonitorPolicy $policy):void {
		$target=self::targets($policy);
		if (!$target && !file_exists(self::RUN) && !is_link(self::RUN)) return;
		(new PrivateServiceState(self::RUN))->exclusive(static function() use ($target):void {
			$owned=self::owned();
			[$pids,$captures]=self::inspect($owned,$target,true);
			if ($target) MonitorStorage::prepare(array_keys($target));
			$retained=[];
			foreach ($owned as $device=>$worker) {
				if (isset($target[$device],$pids[$device]) && self::matches($worker,$target[$device]) && $worker->captures($pids[$device],$captures)) {
					$retained[$device]=true;
				} else $worker->retire();
			}
			foreach (array_diff_key($target,$retained) as $worker) $worker->start();
			if (count(self::observed($target,true))!==count($target)) throw new RuntimeException('Could not confirm all requested ANDwatch monitors.');
		});
	}
}

