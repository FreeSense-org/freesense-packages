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
		if (!is_array($entry) || array_keys($entry) !== ['slot','digest'] || !in_array($entry['slot'],['a','b'],true)
			|| !is_string($entry['digest']) || !preg_match('/\A[0-9a-f]{64}\z/',$entry['digest'])) throw new RuntimeException('Invalid Zabbix process receipt.');
		return $entry;
	}

	private static function configPath(PrivateServiceState $state, array $entry): string {
		return $state->directory.'/agent-'.$entry['slot'].'.conf';
	}

	private static function process(PrivateServiceState $state, array $entry): SupervisedDaemon {
		return new SupervisedDaemon($state,self::BINARY,['-f','-c',self::configPath($state,$entry)],selfDropUser:'zabbix');
	}

	/** Native PID contents are written after the daemon drops privileges. The supervisor uses its own root-owned PID files. */
	private static function requireNativePidDirectory(): void {
		$path = AgentConfiguration::NATIVE_PID_DIR;
		$result = CommandOutput::read(['/usr/bin/id','-u','zabbix'],32);
		$uid = trim($result->stdout);
		if ($result->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,8}\z/',$uid)) throw new RuntimeException('The Zabbix service account is unavailable.');
		if (@lstat($path) === false && (!mkdir($path,0700) || !chown($path,(int)$uid))) throw new RuntimeException('Cannot create the Zabbix PID directory.');
		clearstatcache(true,$path);
		$stat = lstat($path);
		if (!$stat || realpath($path) !== $path || $stat['uid'] !== (int)$uid || ($stat['mode'] & 0177777) !== 0040700) {
			throw new RuntimeException('The Zabbix PID directory has an unexpected owner or mode.');
		}
	}

	private static function digest(AgentPolicy $policy, string $config): string {
		return hash('sha256',json_encode($policy->record(),JSON_THROW_ON_ERROR)."\n".$config);
	}

	private static function running(PrivateServiceState $state, array $entry, int $pid, AgentPolicy $policy): bool {
		$config = AgentConfiguration::render($policy);
		return hash_equals($entry['digest'],self::digest($policy,$config))
			&& PrivateFile::read(self::configPath($state,$entry),16384) === $config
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
		if (PrivateFile::read($config,16384) !== null && !unlink($config)) throw new RuntimeException('Cannot retire the previous Zabbix configuration.');
		if (!unlink($state->directory.'/intent.json')) throw new RuntimeException('Cannot retire the previous Zabbix process receipt.');
	}

	public function reconcile(?AgentPolicy $target): void {
		if (!$target?->settings['enabled'] && @lstat(self::RUN) === false) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($state,$target): void {
			$prior = self::intent($state);
			if (!$target?->settings['enabled']) {
				if ($prior !== null) self::retire($state,$prior);
				return;
			}
			$pid = $prior === null ? null : self::process($state,$prior)->pid();
			AgentSockets::inspect($target,$pid,true);
			if ($pid !== null && self::running($state,$prior,$pid,$target)) return;
			self::requireNativePidDirectory();
			$config = AgentConfiguration::render($target);
			$entry = ['slot'=>($prior['slot'] ?? null) === 'a' ? 'b' : 'a','digest'=>self::digest($target,$config)];
			$file = self::configPath($state,$entry);
			PrivateFile::replace($file,$config);
			$validated = CommandOutput::read(['/usr/bin/timeout','-k','1','5',self::BINARY,'-T','-c',$file],4096);
			if ($validated->exitCode !== 0) throw new RuntimeException('The native Zabbix Agent rejected the candidate configuration.');
			if ($prior !== null) self::retire($state,$prior);
			PrivateFile::replace($state->directory.'/intent.json',json_encode($entry,JSON_THROW_ON_ERROR)."\n");
			self::process($state,$entry)->start(static fn(int $owner): bool=>AgentSockets::inspect($target,$owner));
		});
	}
}
