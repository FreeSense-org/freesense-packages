<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

final readonly class AgentRuntime {
	private const string RUN = '/var/run/freesense-zabbix-agent';
	private const string BINARY = '/usr/local/sbin/zabbix_agentd';

	private static function intent(PrivateServiceState $state): ?array {
		$bytes = PrivateFile::read($state->directory.'/intent.json',256);
		if ($bytes === null) {
			foreach (['child.pid','child.pid.supervisor'] as $name) {
				if (@lstat($state->directory.'/'.$name) !== false) throw new RuntimeException('A foreign PID file occupies the Zabbix service directory.');
			}
			return null;
		}
		$entry = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($entry) || array_keys($entry) !== ['slot','digest','material'] || !in_array($entry['slot'],['a','b'],true)
			|| !is_string($entry['digest']) || !preg_match('/\A[0-9a-f]{64}\z/',$entry['digest'])
			|| !is_string($entry['material']) || !preg_match('/\A(?:[0-9a-f]{64})?\z/',$entry['material'])) throw new RuntimeException('Invalid Zabbix process receipt.');
		return $entry;
	}

	private static function configPath(PrivateServiceState $state, array $entry): string {
		return $state->directory.'/agent-'.$entry['slot'].'.conf';
	}

	private static function process(PrivateServiceState $state, array $entry): SupervisedDaemon {
		return new SupervisedDaemon($state,self::BINARY,['-f','-c',self::configPath($state,$entry)],selfDropUser:'zabbix');
	}

	/** Native PID contents are written after the daemon drops privileges. The supervisor uses its own root-owned PID files. */
	private static function requireNativeDirectory(string $path): int {
		$result = CommandOutput::read(['/usr/bin/id','-u','zabbix'],32);
		$uid = trim($result->stdout);
		if ($result->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,8}\z/',$uid)) throw new RuntimeException('The Zabbix service account is unavailable.');
		if (@lstat($path) === false && (!mkdir($path,0700) || !chown($path,(int)$uid))) throw new RuntimeException('Cannot create the Zabbix PID directory.');
		clearstatcache(true,$path);
		$stat = lstat($path);
		if (!$stat || realpath($path) !== $path || $stat['uid'] !== (int)$uid || ($stat['mode'] & 0177777) !== 0040700) {
			throw new RuntimeException('The Zabbix PID directory has an unexpected owner or mode.');
		}
		return (int)$uid;
	}

	/** Write the generation's private files for the agent account (the agent reads them after it drops privileges). */
	private static function writeMaterial(string $slot, array $files, int $uid): void {
		foreach ($files as $name=>$contents) {
			$path = AgentConfiguration::materialPath($slot,$name);
			PrivateFile::replace($path,$contents);
			if (!chown($path,$uid) || !chmod($path,0400)) throw new RuntimeException('Cannot secure the Zabbix TLS material.');
		}
	}

	private static function retireMaterial(string $slot): void {
		foreach (AgentConfiguration::MATERIAL as $name) {
			$path = AgentConfiguration::materialPath($slot,$name);
			if (@lstat($path) !== false && !unlink($path)) throw new RuntimeException('Cannot retire the previous Zabbix TLS material.');
		}
	}

	private static function digest(AgentPolicy $policy, string $config): string {
		return hash('sha256',json_encode($policy->record(),JSON_THROW_ON_ERROR)."\n".$config);
	}

	private static function running(PrivateServiceState $state, array $entry, int $pid, AgentPolicy $policy, ?string $material = null): bool {
		$config = AgentConfiguration::render($policy,$entry['slot']);
		return hash_equals($entry['digest'],self::digest($policy,$config)) && ($material === null || $entry['material'] === $material)
			&& PrivateFile::read(self::configPath($state,$entry),65536) === $config
			&& AgentSockets::inspect($policy,$pid);
	}

	public function observed(?AgentPolicy $approved): bool {
		if (@lstat(self::RUN) === false) return false;
		$state = new PrivateServiceState(self::RUN);
		return $state->exclusive(static function() use ($state,$approved): bool {
			$entry = self::intent($state);
			if ($entry === null || ($pid = self::process($state,$entry)->pid()) === null) return false;
			if (!$approved?->settings['enabled'] || !self::running($state,$entry,$pid,$approved)) {
				throw new RuntimeException('The running agent does not match its approved policy and listeners.');
			}
			return true;
		});
	}

	private static function retire(PrivateServiceState $state, array $entry): void {
		self::process($state,$entry)->stop();
		$config = self::configPath($state,$entry);
		if (PrivateFile::read($config,65536) !== null && !unlink($config)) throw new RuntimeException('Cannot retire the previous Zabbix configuration.');
		self::retireMaterial($entry['slot']);
		if (!unlink($state->directory.'/intent.json')) throw new RuntimeException('Cannot retire the previous Zabbix process receipt.');
	}

	/** @param array<string,string> $material the private TLS files of the target (see AgentMaterial) */
	public function reconcile(?AgentPolicy $target, array $material = []): void {
		if (!$target?->settings['enabled'] && @lstat(self::RUN) === false) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($state,$target,$material): void {
			$prior = self::intent($state);
			if (!$target?->settings['enabled']) {
				if ($prior !== null) self::retire($state,$prior);
				return;
			}
			$pid = $prior === null ? null : self::process($state,$prior)->pid();
			AgentSockets::inspect($target,$pid,true);
			$digest = AgentMaterial::digest($material);
			if ($pid !== null && self::running($state,$prior,$pid,$target,$digest)) return;
			$uid = self::requireNativeDirectory(AgentConfiguration::NATIVE_PID_DIR);
			self::requireNativeDirectory(AgentConfiguration::MATERIAL_DIR);
			$slot = ($prior['slot'] ?? null) === 'a' ? 'b' : 'a';
			$config = AgentConfiguration::render($target,$slot);
			$entry = ['slot'=>$slot,'digest'=>self::digest($target,$config),'material'=>$digest];
			$file = self::configPath($state,$entry);
			self::retireMaterial($slot);
			self::writeMaterial($slot,$material,$uid);
			PrivateFile::replace($file,$config);
			$validated = CommandOutput::read(['/usr/bin/timeout','-k','1','5',self::BINARY,'-T','-c',$file],4096);
			if ($validated->exitCode !== 0) throw new RuntimeException('The native Zabbix Agent rejected the candidate configuration.');
			if ($prior !== null) self::retire($state,$prior);
			PrivateFile::replace($state->directory.'/intent.json',json_encode($entry,JSON_THROW_ON_ERROR)."\n");
			self::process($state,$entry)->start(static fn(int $owner): bool=>AgentSockets::inspect($target,$owner));
		});
	}
}
