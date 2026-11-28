<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\Config\PrivateFile;
use FreeSense\System\Native\{ProcessFacts,SystemInfo};
use FreeSense\System\{PrivateServiceState,SupervisedDaemon};
use RuntimeException;

/** One independently supervised passive monitor, identified by a validated device and an approved role. */
final readonly class MonitorWorker {
	public string $role;
	public string $device;
	private string $directory;

	public function __construct(public MonitorPolicy $policy) {
		if (!$policy->enabled || count($policy->bindings)!==1) throw new RuntimeException('The ANDwatch worker requires one approved device.');
		$this->role=array_key_first($policy->bindings);
		$this->device=$policy->bindings[$this->role];
		$this->directory=MonitorRuntime::RUN.'/monitor-'.$this->device;
	}

	private function daemon():SupervisedDaemon {
		$options=$this->policy->options[$this->role];
		if ($options->notifications) throw new RuntimeException('The ANDwatch notification service is unavailable.');
		$args=['-f','-s','-L',MonitorRuntime::DATA,'-O',(string)$options->retentionDays];
		$expression=$options->expression();
		if ($expression!==null) array_push($args,'-F',$expression);
		$args[]=$this->device;
		return new SupervisedDaemon(new PrivateServiceState($this->directory),'/usr/local/bin/andwatchd',$args);
	}

	public function pid():?int { return $this->daemon()->pid(); }

	public function captures(int $pid,array $bpf,ProcessFacts $processes=new SystemInfo()):bool {
		$mine=array_values(array_filter($bpf,static fn(array $row):bool=>($row['pid']??null)===$pid));
		if (count($mine)!==1 || ($mine[0]['interface-name']??null)!==$this->device || ($mine[0]['immediate']??null)!==true
			|| ($mine[0]['direction']??null)!=='bidirectional' || ($mine[0]['promiscuous']??false)!==false) return false;
		$history=MonitorRuntime::DATA.'/'.$this->device.'.sqlite';
		$vendors=MonitorRuntime::DATA.'/ma_db.sqlite';
		try {
			return self::mode($processes->holders($history),$pid)==='rw' && self::mode($processes->holders($vendors),$pid)==='r';
		} catch (RuntimeException|\InvalidArgumentException) {
			return false;
		}
	}

	/** The access mode of the last descriptor of andwatchd on the file: 'rw', 'r' (read-only), or null when none or not readable. */
	private static function mode(array $holders,int $pid):?string {
		$mode=null;
		foreach ($holders as $row) {
			if (($row['pid']??null)!==$pid || ($row['comm']??null)!=='andwatchd') continue;
			$flags=is_string($row['flags']??null)?$row['flags']:'';
			$mode=!str_contains($flags,'r')?null:(str_contains($flags,'w')?'rw':'r');
		}
		return $mode;
	}

	public function start():void {
		$daemon=$this->daemon();
		PrivateFile::replace($this->directory.'/intent.json',json_encode(MonitorApproval::record($this->policy),JSON_THROW_ON_ERROR)."\n");
		$daemon->start(fn(int $pid):bool=>$this->captures($pid,MonitorRuntime::captureDevices()),environment:['PATH'=>'/bin:/usr/bin:/sbin:/usr/sbin','LC_ALL'=>'C']);
	}

	public function retire():void {
		$this->daemon()->stop();
		foreach (['child.pid','intent.json'] as $name) {
			$path=$this->directory.'/'.$name;
			clearstatcache(true,$path);
			if (file_exists($path) && !unlink($path)) throw new RuntimeException('Cannot retire ANDwatch worker state.');
		}
		if (!rmdir($this->directory)) throw new RuntimeException('Unexpected ANDwatch worker state remains.');
	}
}

