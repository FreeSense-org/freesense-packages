<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Softflowd;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,ProcessLookup,SupervisedDaemon};
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemInfo};
use RuntimeException;

/** One approved capture device, its native process, control endpoint and retained runtime files. */
final readonly class FlowWorker {
	private const string DAEMON='/usr/local/bin/softflowd';
	private const string CONTROL='/usr/local/bin/softflowctl';
	private string $dir;
	private string $socket;
	private string $pidfile;
	public string $device;
	public string $role;

	public function __construct(public int $index,public FlowPolicy $policy,private ProcessFacts $processes=new SystemInfo(),private NetworkFacts $network=new SystemInfo()) {
		if ($index<1 || $index>16 || count($policy->bindings)!==1) throw new RuntimeException('Invalid flow worker binding.');
		$this->dir=FlowRuntime::DIRECTORY.'/worker-'.$index;
		$this->socket=$this->dir.'/control.sock';
		$this->pidfile=$this->dir.'/native.pid';
		$this->role=array_key_first($policy->bindings);
		$this->device=$policy->bindings[$this->role];
	}

	private function argv(): array {
		return [self::DAEMON,'-i',$this->index.':'.$this->device,'-p',$this->pidfile,'-c',$this->socket,...$this->policy->arguments()];
	}

	private function nodes(): array {
		$nodes=[];
		foreach (['native.pid'=>0100000,'control.sock'=>0140000] as $file=>$type) {
			$path=$this->dir.'/'.$file;
			clearstatcache(true,$path);
			$s=@lstat($path);
			if ($s===false) continue;
			if (($s['mode']&0170000)!==$type || $s['uid']!==0 || $s['nlink']!==1 || ($s['mode']&0022)!==0) {
				throw new RuntimeException('Unsafe native flow worker file.');
			}
			$nodes[$file]=[$s['dev'],$s['ino'],$s['mode'],$s['uid'],$s['gid']];
		}
		return $nodes;
	}

	/** Read exact local process + socket ownership even after a capture device has gone away. */
	public function pid(array $sockets): ?int {
		$nodes=$this->nodes();
		$receipt=PrivateFile::read($this->dir.'/files.json',1024);
		$pinned=$receipt===null ? [] : json_decode($receipt,true,flags:JSON_THROW_ON_ERROR);
		foreach ($nodes as $name=>$node) {
			if ($receipt!==null && ($pinned[$name]??null)!==$node) throw new RuntimeException('Native flow worker file ownership changed.');
		}
		$listeners=array_values(array_filter($sockets,fn(array $row): bool => ($row['local']??null)===$this->socket));
		if ($listeners===[]) {
			if ($nodes!==[] && $receipt===null) throw new RuntimeException('Unconfirmed native flow worker files remain.');
			if (isset($nodes['native.pid'])) {
				$pid=$this->readPid();
				// A running or reused PID without its verified listener is never signalled or removed.
				if ((new ProcessLookup($this->processes))->process($pid)!==null) {
					throw new RuntimeException('Native flow worker PID is still in use without its owned control socket.');
				}
			}
			return null;
		}
		$row=$listeners[0];
		$pid=$this->readPid();
		if (count($nodes)!==2 || count($listeners)!==1 || ($row['user']??null)!=='nobody' || ($row['command']??null)!=='softflowd'
			|| ($row['proto']??null)!=='stream' || ($row['pid']??null)!==$pid) throw new RuntimeException('The flow control socket belongs to another process.');
		$process=(new ProcessLookup($this->processes))->process($pid);
		if ($process===null || $process['path']!==self::DAEMON || $process['comm']!=='softflowd'
			|| implode(' ',$process['args']??[])!==implode(' ',$this->argv())) {
			throw new RuntimeException('The flow worker executable or export arguments differ from its approval.');
		}
		if ($receipt===null) PrivateFile::replace($this->dir.'/files.json',json_encode($nodes,JSON_THROW_ON_ERROR)."\n");
		return $pid;
	}

	private function readPid(): int {
		$raw=@file_get_contents($this->pidfile,length:16);
		if (!is_string($raw) || !preg_match('/\A[1-9][0-9]{0,8}\n?\z/',$raw)) throw new RuntimeException('Invalid native flow worker PID file.');
		return (int)$raw;
	}

	public function start(): void {
		new PrivateServiceState($this->dir);
		if (array_diff(scandir($this->dir),['.','..'])) throw new RuntimeException('The flow worker directory is occupied.');
		PrivateFile::replace($this->dir.'/intent.json',json_encode($this->policy->record(),JSON_THROW_ON_ERROR)."\n");
		// Normal daemon mode chroots and drops to nobody. Foreground debug mode remains privileged.
		$launch = ['/usr/bin/timeout','-f','-k','2','8',...$this->argv()];
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments($launch),4096,['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin','LC_ALL'=>'C']);
		if ($result->exitCode!==0) throw new RuntimeException('Cannot start the approved flow worker.');
		for ($i=0;$i<30;$i++) {
			$sockets=FlowRuntime::sockets($this->network);
			foreach ($sockets as $row) {
				if (($row['local']??null)===$this->socket && ($row['user']??null)==='nobody' && $this->pid($sockets)!==null) return;
			}
			usleep(50000);
		}
		throw new RuntimeException('Native flow worker readiness timed out.');
	}

	public function remove(?int $pid): void {
		if ($pid!==null) {
			if ($this->pid(FlowRuntime::sockets($this->network))!==$pid) throw new RuntimeException('The managed flow worker changed during stop.');
			$result=CommandOutput::read(['/usr/bin/timeout','-k','1','5',self::CONTROL,'-c',$this->socket,'shutdown'],4096);
			if ($result->exitCode!==0) throw new RuntimeException('The flow worker did not accept graceful shutdown.');
			for ($i=0;$i<40;$i++) {
				if ((new ProcessLookup($this->processes))->process($pid)===null) break;
				usleep(50000);
			}
		}
		if ($this->pid(FlowRuntime::sockets($this->network))!==null) throw new RuntimeException('The native flow worker is still running.');
		foreach (array_keys($this->nodes()) as $file) {
			if (!unlink($this->dir.'/'.$file)) throw new RuntimeException('Cannot remove owned flow worker files.');
		}
		foreach (['files.json','intent.json'] as $file) {
			$path=$this->dir.'/'.$file;
			if (PrivateFile::read($path,32768)!==null && !unlink($path)) throw new RuntimeException('Cannot retire flow worker approval.');
		}
		if (!rmdir($this->dir)) throw new RuntimeException('Cannot retire native worker directory.');
	}
}

