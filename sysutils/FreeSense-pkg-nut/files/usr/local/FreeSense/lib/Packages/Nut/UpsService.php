<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Nut;

use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemFacts,SystemInfo};
use FreeSense\System\PrivateServiceState;
use FreeSense\System\ProcessLookup;
use FreeSense\System\SupervisedDaemon;
use FreeSense\Validation\TextFormat;
use RuntimeException;
use Throwable;

/** The NUT processes use package-private sockets and configuration. The package monitors one supply. */
final readonly class UpsService {
	private const string CONFIG='/var/run/freesense-ups-data';
	private const string CONTROL='/var/run/freesense-ups';
	private PrivateServiceState $state;

	private ProcessLookup $lookup;

	public function __construct(private SystemFacts $system=new SystemInfo(),private NetworkFacts $network=new SystemInfo(),ProcessFacts $processes=new SystemInfo()) {
		$this->state=new PrivateServiceState(self::CONTROL);
		$this->lookup=new ProcessLookup($processes);
	}

	private function active(): ?array {
		$file=self::CONTROL.'/active.json';
		if (!is_file($file)) { return null; }
		$value=json_decode(file_get_contents($file),true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($value) || !TextFormat::ServiceIdentifier->accepts($value['name']??'') || !preg_match('/\A[a-f0-9]{64}\z/D',$value['revision']??'')
			|| (!array_key_exists('driver',$value) || ($value['driver']!==null && !TextFormat::ServiceIdentifier->accepts($value['driver'])))) {
			throw new RuntimeException('Invalid UPS ownership record.');
		}
		return $value;
	}

	private static function jobs(array $record): array {
		$processes=[];
		foreach (['driver','server','monitor'] as $kind) {
			if ($kind!=='monitor' && $record['driver']===null) { continue; }
			$state=new PrivateServiceState(self::CONTROL.'/'.$kind);
			[$binary,$argv]=match ($kind) {
				'driver'=>['/usr/local/libexec/nut/'.$record['driver'],['-F','-a',$record['name'],'-u','nut']],
				'server'=>['/usr/local/sbin/upsd',['-F','-u','nut']],
				'monitor'=>['/usr/local/sbin/upsmon',['-F','-u','nut','-W','2']],
			};
			$processes[$kind]=new SupervisedDaemon($state,$binary,$argv);
		}
		return $processes;
	}

	private static function localServer(int $pid,NetworkFacts $network): bool {
		$seen=false;
		foreach ($network->sockets('inet') as $socket) {
			if ($socket['pid']!==$pid || $socket['proto']!=='tcp4' || $socket['listening']!==true || $socket['local']['port']!==3493) { continue; }
			if ($socket['local']['address']!=='127.0.0.1') { return false; }
			$seen=true;
		}
		foreach ($network->sockets('inet6') as $socket) {
			if ($socket['pid']!==$pid || $socket['proto']!=='tcp6' || $socket['listening']!==true || $socket['local']['port']!==3493) { continue; }
			if ($socket['local']['address']!=='::1') { return false; }
		}
		return $seen;
	}

	private function stopLocked(?array $active): void {
		if ($active===null) { return; }
		foreach (array_reverse(self::jobs($active),true) as $name=>$process) {
			if ($name==='monitor' && ($pid=$process->pid())!==null) {
				// The privileged NUT parent waits on its monitoring child. End that child before its supervisor.
				$monitor=['comm'=>'upsmon','user'=>'nut','ppid'=>$pid];
				if (count($this->lookup->find($monitor))===1) {
					CommandOutput::read(['/bin/pkill','-TERM','-P',(string)$pid,'-u','nut','-x','upsmon'],128);
					for ($i=0;$i<60;++$i) {
						if ($this->lookup->find($monitor)===[]) { break; }
						usleep(50000);
					}
					usleep(50000);
				}
			}
			// The PID record can stay locked briefly while its verified child exits and daemon(8) reaps it.
			for ($attempt=0;;++$attempt) {
				try { $process->stop(); break; }
				catch (RuntimeException $error) {
					if ($attempt===5) { throw $error; }
					usleep(100000);
				}
			}
		}
		foreach (['ups.conf','upsd.users','upsd.conf','upsmon.conf','simulation.dev'] as $name) {
			$path=self::CONFIG.'/config/'.$name;
			if (is_file($path) && !unlink($path)) { throw new RuntimeException('Could not clear prior UPS configuration.'); }
		}
		if (!unlink(self::CONTROL.'/active.json')) { throw new RuntimeException('Could not clear UPS ownership record.'); }
	}

	public function stop(): void { $this->state->exclusive(fn()=>$this->stopLocked($this->active())); }

	private static function prepare(string $dir,int $owner,int $group,int $mode): void {
		$stat=@lstat($dir);
		if ($stat===false) {
			if (!mkdir($dir,0700) || !chown($dir,$owner) || !chgrp($dir,$group) || !chmod($dir,$mode)) {
				throw new RuntimeException('Could not prepare protected UPS runtime storage.');
			}
		}
		clearstatcache(true,$dir);
		if (realpath($dir)!==$dir || fileowner($dir)!==$owner || filegroup($dir)!==$group || (fileperms($dir)&07777)!==$mode) {
			throw new RuntimeException('Unsafe UPS runtime storage.');
		}
	}

	private static function running(array $jobs,NetworkFacts $network): bool {
		foreach ($jobs as $kind=>$job) {
			$pid=$job->pid();
			if ($pid===null || ($kind==='server' && !self::localServer($pid,$network))) { return false; }
		}
		return true;
	}

	public function apply(UpsConfig $config,string $revision): void {
		$this->state->exclusive(function () use ($config,$revision): void {
			$active=$this->active();
			if ($config->mode()==='disabled') { $this->stopLocked($active); return; }
			$record=['name'=>$config->name(),'driver'=>$config->driver(),'source'=>$config->source(),'revision'=>$revision];
			if ($record===$active && self::running(self::jobs($active),$this->network)) { UpsStatus::read($config->source()); return; }
			$user=trim(CommandOutput::read(['/usr/bin/id','-u','nut'],16)->stdout);
			$group=trim(CommandOutput::read(['/usr/bin/id','-g','nut'],16)->stdout);
			if (!ctype_digit($user) || !ctype_digit($group) || (int)$user===0 || (int)$group===0) { throw new RuntimeException('The NUT service account is unavailable.'); }
			$path=self::CONFIG.'/config';
			$socket=self::CONFIG.'/state';
			self::prepare(self::CONFIG,0,(int)$group,0750);
			self::prepare($path,0,(int)$group,0750);
			self::prepare($socket,(int)$user,(int)$group,0700);
			$driver=$config->driver();
			if ($driver!==null && !is_executable('/usr/local/libexec/nut/'.$driver)) { throw new RuntimeException('The selected NUT driver is not installed.'); }
			$port=$config->publicFields()['serialPort']??null;
			if ($port!==null && (realpath($port)!==$port || @filetype($port)!=='char')) { throw new RuntimeException('The selected serial callout is unavailable.'); }
			$files=$config->files($path,bin2hex(random_bytes(24)));
			$previousFiles=[];
			if ($active!==null && $active!==$record && self::running(self::jobs($active),$this->network)) {
				foreach (['ups.conf','upsd.conf','upsd.users','upsmon.conf','simulation.dev'] as $name) {
					$file="$path/$name";
					if (!is_file($file)) { continue; }
					if (realpath($file)!==$file || fileowner($file)!==0 || filesize($file)>32768) { throw new RuntimeException('Unsafe active UPS configuration.'); }
					$data=file_get_contents($file);
					if ($data===false) { throw new RuntimeException('Could not preserve the active UPS configuration.'); }
					$previousFiles[$name]=$data;
				}
			}
			$this->stopLocked($active);
			try {
				$this->startLocked($record,$files,(int)$group);
			} catch (Throwable $error) {
				if ($previousFiles!==[]) { $this->startLocked($active,$previousFiles,(int)$group); }
				throw $error;
			}
		});
	}

	private function startLocked(array $record, #[\SensitiveParameter] array $files,int $group): void {
		$path=self::CONFIG.'/config';
		$socket=self::CONFIG.'/state';
		PrivateFile::replace(self::CONTROL.'/active.json',json_encode($record,JSON_THROW_ON_ERROR));
		try {
			foreach ($files as $name=>$contents) {
				PrivateFile::replace("$path/$name",$contents);
				if (!chgrp("$path/$name",(int)$group) || !chmod("$path/$name",0640)) { throw new RuntimeException('Could not protect NUT configuration.'); }
			}
			$env=['NUT_CONFPATH'=>$path,'NUT_STATEPATH'=>$socket,'NUT_ALTPIDPATH'=>$socket,'NUT_PIDPATH'=>$socket,'PATH'=>'/bin:/usr/bin:/usr/local/bin','LC_ALL'=>'C'];
			$network=$this->network;
			foreach (self::jobs($record) as $kind=>$job) {
				$job->start(static function (int $pid) use ($kind,$socket,$record,$network): bool {
					if ($kind==='driver') {
						$file="$socket/".$record['driver'].'-'.$record['name'];
						clearstatcache(true,$file);
						return @filetype($file)==='socket';
					}
					if ($kind==='server') {
						if (!self::localServer($pid,$network)) { return false; }
						try { UpsStatus::read($record['source']); return true; } catch (RuntimeException) { return false; }
					}
					return true;
				},environment:$env);
			}
			UpsStatus::read($record['source']);
		} catch (Throwable $error) {
			$this->stopLocked($record);
			throw new RuntimeException('Could not start the saved UPS monitor. Verify the connection and service account.',previous:$error);
		}
	}

	public function status(UpsConfig $config,string $revision): array {
		try {
			$active=$this->active();
			if ($active===null) { return ['state'=>'stopped','summary'=>'UPS monitor is stopped','variables'=>[]]; }
			if (!hash_equals($active['revision'],$revision)) { return ['state'=>'pending','summary'=>'UPS settings await application','variables'=>[]]; }
			if (!self::running(self::jobs($active),$this->network)) { throw new RuntimeException('UPS monitor is unavailable.'); }
			return UpsStatus::read($config->source());
		} catch (Throwable) { return ['state'=>'unavailable','summary'=>'UPS monitor or its data server is unavailable','variables'=>[]]; }
	}

	public function critical(UpsConfig $config,string $revision): void {
		$this->state->exclusive(function () use ($config,$revision): void {
			$active=$this->active();
			if ($active===null || !hash_equals($active['revision'],$revision) || !self::running(self::jobs($active),$this->network)) {
				throw new RuntimeException('The critical UPS event does not belong to the active monitor.');
			}
			// NUT sets FSD only after its native critical-supply decision. A stale or manual request cannot claim it.
			$variables=UpsStatus::read($config->source())['variables'];
			$flags=explode(' ',$variables['ups.status']??'');
			if (!in_array('FSD',$flags,true) && !(in_array('OB',$flags,true) && in_array('LB',$flags,true))) {
				throw new RuntimeException('The UPS has no confirmed shutdown condition.');
			}
			$armed=$this->system->sysctlOrNull('security.jail.jailed')===0 && $config->mode()!=='dummy' && $config->publicFields()['shutdown']==='poweroff';
			PrivateFile::replace(self::CONTROL.'/last-critical.json',json_encode(['at'=>time(),'revision'=>$revision,'action'=>$armed?'poweroff':'monitor'],JSON_THROW_ON_ERROR));
			if ($armed && CommandOutput::read(['/sbin/shutdown','-p','now'],512)->exitCode!==0) {
				throw new RuntimeException('FreeBSD rejected the authorized graceful shutdown.');
			}
		});
	}
}
