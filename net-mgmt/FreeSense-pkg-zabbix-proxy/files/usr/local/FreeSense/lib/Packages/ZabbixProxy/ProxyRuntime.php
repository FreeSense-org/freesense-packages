<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

final readonly class ProxyRuntime {
	private const string RUN = '/var/run/freesense-zabbix-proxy';
	private const string BINARY = '/usr/local/sbin/zabbix_proxy';

	private static function intent(PrivateServiceState $state): ?array {
		$bytes = PrivateFile::read($state->directory.'/intent.json',256);
		if ($bytes === null) {
			foreach (['child.pid','child.pid.supervisor'] as $name) {
				if (@lstat($state->directory.'/'.$name) !== false) throw new RuntimeException('A foreign PID file occupies the Zabbix proxy service directory.');
			}
			return null;
		}
		$entry = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($entry) || array_keys($entry) !== ['slot','digest','material'] || !in_array($entry['slot'],['a','b'],true)
			|| !is_string($entry['digest']) || !preg_match('/\A[0-9a-f]{64}\z/',$entry['digest'])
			|| !is_string($entry['material']) || !preg_match('/\A(?:[0-9a-f]{64})?\z/',$entry['material'])) throw new RuntimeException('Invalid Zabbix proxy process receipt.');
		return $entry;
	}

	private static function configPath(PrivateServiceState $state, array $entry): string {
		return $state->directory.'/proxy-'.$entry['slot'].'.conf';
	}

	private static function process(PrivateServiceState $state, array $entry): SupervisedDaemon {
		return new SupervisedDaemon($state,self::BINARY,['-f','-c',self::configPath($state,$entry)],selfDropUser:'zabbix');
	}

	/** A directory the unprivileged proxy writes to after it drops privileges (PID file, SQLite buffer). */
	private static function requireNativeDirectory(string $path, int $uid): void {
		if (@lstat($path) === false && (!mkdir($path,0700,true) || !chown($path,$uid))) throw new RuntimeException('Cannot create a Zabbix proxy directory.');
		clearstatcache(true,$path);
		$stat = lstat($path);
		if (!$stat || realpath($path) !== $path || $stat['uid'] !== $uid || ($stat['mode'] & 0177777) !== 0040700) {
			throw new RuntimeException('A Zabbix proxy directory has an unexpected owner or mode.');
		}
	}

	private static function accountId(): int {
		$result = CommandOutput::read(['/usr/bin/id','-u','zabbix'],32);
		$uid = trim($result->stdout);
		if ($result->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,8}\z/',$uid)) throw new RuntimeException('The Zabbix service account is unavailable.');
		return (int)$uid;
	}

	/** Write the generation's private files for the proxy account (read after it drops privileges). */
	private static function writeMaterial(string $slot, array $files, int $uid): void {
		foreach ($files as $name=>$contents) {
			$path = ProxyConfiguration::materialPath($slot,$name);
			PrivateFile::replace($path,$contents);
			if (!chown($path,$uid) || !chmod($path,0400)) throw new RuntimeException('Cannot secure the Zabbix proxy TLS material.');
		}
	}

	private static function retireMaterial(string $slot): void {
		foreach (ProxyConfiguration::MATERIAL as $name) {
			$path = ProxyConfiguration::materialPath($slot,$name);
			if (@lstat($path) !== false && !unlink($path)) throw new RuntimeException('Cannot retire the previous Zabbix proxy TLS material.');
		}
	}

	private static function digest(ProxyPolicy $policy, string $config): string {
		return hash('sha256',json_encode($policy->record(),JSON_THROW_ON_ERROR)."\n".$config);
	}

	private static function running(PrivateServiceState $state, array $entry, int $pid, ProxyPolicy $policy, ?string $material = null): bool {
		$config = ProxyConfiguration::render($policy,$entry['slot']);
		return hash_equals($entry['digest'],self::digest($policy,$config)) && ($material === null || $entry['material'] === $material)
			&& PrivateFile::read(self::configPath($state,$entry),65536) === $config
			&& ProxySockets::inspect($policy,$pid);
	}

	public function observed(?ProxyPolicy $approved): bool {
		if (@lstat(self::RUN) === false) return false;
		$state = new PrivateServiceState(self::RUN);
		return $state->exclusive(static function() use ($state,$approved): bool {
			$entry = self::intent($state);
			if ($entry === null || ($pid = self::process($state,$entry)->pid()) === null) return false;
			if (!$approved?->settings['enabled'] || !self::running($state,$entry,$pid,$approved)) {
				throw new RuntimeException('The running Zabbix proxy does not match its approved policy and listeners.');
			}
			return true;
		});
	}

	private static function retire(PrivateServiceState $state, array $entry): void {
		self::process($state,$entry)->stop();
		$config = self::configPath($state,$entry);
		if (PrivateFile::read($config,65536) !== null && !unlink($config)) throw new RuntimeException('Cannot retire the previous Zabbix proxy configuration.');
		self::retireMaterial($entry['slot']);
		if (!unlink($state->directory.'/intent.json')) throw new RuntimeException('Cannot retire the previous Zabbix proxy process receipt.');
	}

	/** @param array<string,string> $material the private TLS files of the target (see ProxyMaterial) */
	public function reconcile(?ProxyPolicy $target, array $material = []): void {
		if (!$target?->settings['enabled'] && @lstat(self::RUN) === false) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($state,$target,$material): void {
			$prior = self::intent($state);
			if (!$target?->settings['enabled']) {
				if ($prior !== null) self::retire($state,$prior);
				return;
			}
			$pid = $prior === null ? null : self::process($state,$prior)->pid();
			ProxySockets::inspect($target,$pid,true);
			$digest = ProxyMaterial::digest($material);
			if ($pid !== null && self::running($state,$prior,$pid,$target,$digest)) return;
			$uid = self::accountId();
			foreach ([ProxyConfiguration::RUN_DIRECTORY,ProxyConfiguration::MATERIAL_DIR,ProxyPolicy::TRAPPER_DIRECTORY] as $directory) {
				self::requireNativeDirectory($directory,$uid);
			}
			$slot = ($prior['slot'] ?? null) === 'a' ? 'b' : 'a';
			$config = ProxyConfiguration::render($target,$slot);
			$entry = ['slot'=>$slot,'digest'=>self::digest($target,$config),'material'=>$digest];
			$file = self::configPath($state,$entry);
			self::retireMaterial($slot);
			self::writeMaterial($slot,$material,$uid);
			PrivateFile::replace($file,$config);
			if ($prior !== null) self::retire($state,$prior);
			PrivateFile::replace($state->directory.'/intent.json',json_encode($entry,JSON_THROW_ON_ERROR)."\n");
			self::process($state,$entry)->start(static fn(int $owner): bool=>ProxySockets::inspect($target,$owner));
		});
	}
}
