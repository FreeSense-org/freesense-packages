<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

/** Manage the signed agent without consulting stock configuration or a previous USM database. */
final readonly class AgentRuntime {
	private const string RUN='/var/run/freesense-net-snmp';
	private const string INTENT=self::RUN.'/intent.json';
	private const string PERSIST=self::RUN.'/persistent';
	private AgentConfiguration $configuration;
	private AgentEngine $engine;

	public function __construct(ConfigurationStore $store) {
		$this->configuration=new AgentConfiguration(new AgentSecrets($store));
		$this->engine=new AgentEngine($store->directory.'/net-snmp-engine.json');
	}

	private static function digest(AgentPolicy $policy):string {
		return hash('sha256',json_encode($policy->record(),JSON_THROW_ON_ERROR));
	}

	private static function intent():?array {
		$bytes=PrivateFile::read(self::INTENT,512);
		if ($bytes===null) {
			if (@lstat(self::RUN.'/child.pid')!==false) throw new RuntimeException('An unconfirmed process owns the SNMP service directory.');
			return null;
		}
		$row=json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row)!==['instance','policy','config','storeNode']
			|| !is_array($row['storeNode']) || array_keys($row['storeNode'])!==[0,1] || !is_int($row['storeNode'][0]) || !is_int($row['storeNode'][1])
			|| !is_string($row['instance']) || !preg_match('/\A[0-9a-f]{32}\z/',$row['instance'])
			|| !is_string($row['policy']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['policy'])
			|| !is_string($row['config']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['config'])) throw new RuntimeException('Invalid SNMP process receipt.');
		return $row;
	}

	private static function filename(array $intent):string { return self::RUN.'/agent-'.$intent['instance'].'.conf'; }

	private static function daemon(PrivateServiceState $state,array $intent):SupervisedDaemon {
		return new SupervisedDaemon($state,'/usr/local/sbin/snmpd',['-f','-Lo','-C','-c',self::filename($intent),'-I','-smux','-u','nobody','-g','nobody']);
	}

	private static function intact(array $intent):bool {
		$bytes=PrivateFile::read(self::filename($intent),131072);
		return $bytes!==null && hash_equals($intent['config'],hash('sha256',$bytes));
	}

	private static function droppedOwner():array {
		$ids=[];
		foreach (['-u','-g'] as $flag) {
			$result=CommandOutput::read(['/usr/bin/id',$flag,'nobody'],64);
			$id=trim($result->stdout);
			if ($result->exitCode!==0 || !preg_match('/\A[1-9][0-9]{0,9}\z/',$id)) throw new RuntimeException('Cannot verify the native SNMP account.');
			$ids[]=(int)$id;
		}
		return $ids;
	}

	private static function retire(PrivateServiceState $state,array $intent):void {
		self::daemon($state,$intent)->stop();
		$conf=self::filename($intent);
		if (PrivateFile::read($conf,131072)!==null && !unlink($conf)) throw new RuntimeException('Cannot remove the protected SNMP launch file.');
		if (@lstat(self::PERSIST)!==false) {
			PrivateServiceState::requireDirectory($state->directory);
			clearstatcache(true,self::PERSIST);
			$leaf=lstat(self::PERSIST);
			$owners=[[0,0],self::droppedOwner()];
			// Stock snmpd transfers just this leaf and its localized USM database to its unprivileged account.
			if ($leaf===false || realpath(self::PERSIST)!==self::PERSIST || ($leaf['mode']&0177777)!==0040700
				|| [$leaf['dev'],$leaf['ino']]!==$intent['storeNode'] || !in_array([$leaf['uid'],$leaf['gid']],$owners,true)) {
				throw new RuntimeException('The private SNMP persistence directory changed ownership or identity.');
			}
			foreach (array_diff(scandir(self::PERSIST),['.','..']) as $name) {
				$path=self::PERSIST.'/'.$name;
				$st=lstat($path);
				if (!preg_match('/\Asnmpd(?:\.[0-9]{1,2})?\.conf(?:\.tmp)?\z/',$name) || $st===false || !in_array([$st['uid'],$st['gid']],$owners,true)
					|| ($st['mode']&0177777)!==0100600 || $st['nlink']!==1 || realpath($path)!==$path) throw new RuntimeException('Unrecognized data in the private SNMP runtime directory.');
				if (!unlink($path)) throw new RuntimeException('Cannot retire native SNMP state.');
			}
			if (!rmdir(self::PERSIST)) throw new RuntimeException('Cannot retire the native SNMP directory.');
		}
		if (file_exists($state->directory.'/child.pid') && !unlink($state->directory.'/child.pid')) throw new RuntimeException('Cannot retire the SNMP PID record.');
		if (!unlink(self::INTENT)) throw new RuntimeException('Cannot retire the SNMP process receipt.');
	}

	public function observe(?AgentPolicy $approved):array {
		if (@lstat(self::RUN)===false) return [];
		$state=new PrivateServiceState(self::RUN);
		return $state->exclusive(static function() use($state,$approved):array {
			$intent=self::intent();
			if ($intent===null || ($pid=self::daemon($state,$intent)->pid())===null) return [];
			if ($approved===null || !$approved->general['enabled'] || self::digest($approved)!==$intent['policy']
				|| !self::intact($intent) || !AgentListeners::match($approved,$pid,false)) throw new RuntimeException('The SNMP agent differs from its approved generation.');
			return AgentListeners::listing($approved);
		});
	}

	public function reconcile(?AgentPolicy $target):void {
		if (!$target?->general['enabled'] && @lstat(self::RUN)===false) return;
		$state=new PrivateServiceState(self::RUN);
		$state->exclusive(function() use($state,$target):void {
			$intent=self::intent();
			$pid=$intent===null?null:self::daemon($state,$intent)->pid();
			if (!$target?->general['enabled']) {
				if ($intent!==null) self::retire($state,$intent);
				return;
			}
			$digest=self::digest($target);
			AgentListeners::match($target,$pid,true,false);
			if ($intent!==null && $pid!==null && $digest===$intent['policy'] && self::intact($intent) && AgentListeners::match($target,$pid,true)) return;
			// Resolve all private credentials before stopping a previously working generation.
			$config=$this->configuration->render($target,$this->engine->reserve());
			if ($intent!==null) self::retire($state,$intent);
			new PrivateServiceState(self::PERSIST);
			if (array_diff(scandir(self::PERSIST),['.','..'])) throw new RuntimeException('Unclaimed SNMP persistent state exists.');
			$st=lstat(self::PERSIST);
			$after=['instance'=>bin2hex(random_bytes(16)),'policy'=>$digest,'config'=>hash('sha256',$config),'storeNode'=>[$st['dev'],$st['ino']]];
			PrivateFile::replace(self::INTENT,json_encode($after,JSON_THROW_ON_ERROR)."\n");
			PrivateFile::replace(self::filename($after),$config);
			$daemon=self::daemon($state,$after);
			$daemon->start(static fn(int $worker):bool=>AgentListeners::match($target,$worker,true),environment:[
				'PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin','LC_ALL'=>'C','MIBS'=>'','SNMPCONFPATH'=>self::RUN,'SNMP_PERSISTENT_DIR'=>self::PERSIST,
			]);
		});
	}
}

