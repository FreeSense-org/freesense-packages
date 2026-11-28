<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Softflowd;

use FreeSense\Config\PrivateFile;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** Manage an independently attested daemon per explicitly selected interface, under a single service lock. */
final class FlowRuntime {
	public const string DIRECTORY='/var/run/freesense-softflowd';

	/** Listening UNIX sockets with their owners (the typed rows of the system helper). */
	public static function sockets(NetworkFacts $facts=new SystemInfo()): array {
		try {
			$rows=$facts->sockets('unix');
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot observe native flow exporter ownership.');
		}
		return array_values(array_filter($rows,static fn(array $row):bool=>($row['connected']??false)!==true));
	}

	/**
	 * Open BPF descriptors as the capture checks use them: pid, command, interface, direction ("bidirectional" for both directions) and locked.
	 * Decoded from the flag letters of the helper row: the fourth letter is the direction (s both, o out, - in), the seventh is l when locked.
	 */
	public static function captures(NetworkFacts $facts=new SystemInfo()): array {
		try {
			$rows=$facts->bpf();
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot observe native flow exporter ownership.');
		}
		$result=[];
		foreach ($rows as $row) {
			$flags=$row['flags']??null;
			if (!is_array($row) || !is_string($flags) || strlen($flags)!==7 || !is_int($row['pid']??null)
				|| !is_string($row['interface']??null) || !is_string($row['command']??null)) throw new RuntimeException('Invalid flow exporter ownership rows.');
			$result[]=['pid'=>$row['pid'],'command'=>$row['command'],'interface'=>$row['interface'],
				'direction'=>match($flags[3]){'s'=>'bidirectional','o'=>'outgoing',default=>'incoming'},'locked'=>$flags[6]==='l'];
		}
		return $result;
	}

	private static function targets(?FlowPolicy $policy): array {
		$workers=[];
		foreach ($policy?->bindings??[] as $role=>$device) {
			$row=$policy->record();
			$row['settings']['roles']=[$role];
			$row['bindings']=[$role=>$device];
			$index=count($workers)+1;
			$workers[$index]=new FlowWorker($index,FlowPolicy::fromRecord($row));
		}
		return $workers;
	}

	private static function owned(): array {
		$slots=[];
		foreach (array_diff(scandir(self::DIRECTORY),['.','..','service.lock']) as $name) {
			if (!preg_match('/\Aworker-([1-9]|1[0-6])\z/',$name,$match)) throw new RuntimeException('Unrecognized entry in flow service directory.');
			$dir=self::DIRECTORY.'/'.$name;
			PrivateServiceState::requireDirectory($dir);
			$contents=array_values(array_diff(scandir($dir),['.','..']));
			if ($contents===[]) continue;
			if (array_diff($contents,['intent.json','files.json','native.pid','control.sock'])) throw new RuntimeException('Unrecognized native flow worker files.');
			$bytes=PrivateFile::read($dir.'/intent.json',32768)??throw new RuntimeException('Unowned native flow worker directory.');
			$policy=FlowPolicy::fromRecord(json_decode($bytes,true,flags:JSON_THROW_ON_ERROR));
			if (json_encode($policy->record(),JSON_THROW_ON_ERROR)."\n"!==$bytes) throw new RuntimeException('Invalid native flow worker receipt.');
			$index=(int)$match[1];
			$slots[$index]=new FlowWorker($index,$policy);
		}
		ksort($slots,SORT_NUMERIC);
		return $slots;
	}

	private static function same(FlowWorker $a,FlowWorker $b): bool { return $a->policy->record()===$b->policy->record(); }

	/** Capture state is scoped to this VNET. Other packet consumers and disjoint third-party exporters are independent. */
	private static function inspect(array $workers,array $targets,bool $checkTargets): array {
		$sockets=self::sockets();
		$pids=[];
		foreach ($workers as $index=>$worker) $pids[$index]=$worker->pid($sockets);
		$links=[];
		foreach (self::captures() as $row) {
			if ($row['command']!=='softflowd') continue;
			$device=$row['interface'];
			$pid=$row['pid'];
			foreach ($targets as $worker) {
				if ($checkTargets && $worker->device===$device && !in_array($pid,$pids,true)) throw new RuntimeException('Another flow exporter already captures the selected interface.');
			}
			if ($row['locked'] && $row['direction']==='bidirectional') $links[$pid][]=$device;
		}
		return [$pids,$links];
	}

	private static function observed(array $expected,bool $checkTargets=false): array {
		$owned=self::owned();
		if (!$owned) return [];
		[$pids,$links]=self::inspect($owned,$expected,$checkTargets);
		if (!array_filter($pids)) return [];
		if (array_keys($owned)!==array_keys($expected)) throw new RuntimeException('Some approved flow workers are missing or unexpected.');
		$rows=[];
		foreach ($owned as $index=>$worker) {
			if (!self::same($worker,$expected[$index]) || $pids[$index]===null || ($links[$pids[$index]]??[])!==[$worker->device]) {
				throw new RuntimeException('The active flow workers differ from the approved capture bindings.');
			}
			$rows[]=['index'=>$index,'role'=>$worker->role,'device'=>$worker->device];
		}
		return $rows;
	}

	public function status(?FlowPolicy $approved): array {
		if (!file_exists(self::DIRECTORY) && !is_link(self::DIRECTORY)) return [];
		return (new PrivateServiceState(self::DIRECTORY))->exclusive(static fn(): array => self::observed(self::targets($approved)));
	}

	public function reconcile(?FlowPolicy $target): void {
		$expected=self::targets($target);
		if (!$expected && !file_exists(self::DIRECTORY) && !is_link(self::DIRECTORY)) return;
		(new PrivateServiceState(self::DIRECTORY))->exclusive(static function() use($expected): void {
			$owned=self::owned();
			[$pids,$links]=self::inspect($owned,$expected,true);
			$retained=[];
			foreach ($owned as $index=>$worker) {
				if (isset($expected[$index]) && self::same($worker,$expected[$index]) && $pids[$index]!==null && ($links[$pids[$index]]??[])===[$worker->device]) {
					$retained[$index]=true;
				} else {
					$worker->remove($pids[$index]);
				}
			}
			foreach (array_diff_key($expected,$retained) as $worker) $worker->start();
			if (count(self::observed($expected,true))!==count($expected)) throw new RuntimeException('The complete flow export policy could not be observed.');
		});
	}
}

