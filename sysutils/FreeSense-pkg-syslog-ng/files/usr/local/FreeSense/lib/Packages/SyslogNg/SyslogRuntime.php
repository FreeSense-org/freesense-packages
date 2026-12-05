<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use FreeSense\System\Native\{NetworkFacts,SystemInfo};
use RuntimeException;

final class SyslogRuntime {
	private const string RUN = '/var/run/freesense-syslog-ng';
	private const string BINARY = '/usr/local/sbin/syslog-ng';
	public const string CONTROL = self::RUN.'/control';
	private const array ENV = ['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin','HOME'=>'/var/empty','LC_ALL'=>'C'];

	private static function generation(SyslogPolicy $policy, string $material = ''): string {
		return hash('sha256',json_encode($policy->listeners,JSON_THROW_ON_ERROR)."\n".SyslogConfiguration::render($policy)."\n".$material);
	}

	/** @param array<string,string> $files */
	public static function materialDigest(array $files): string {
		ksort($files);
		return $files === [] ? '' : hash('sha256',json_encode($files,JSON_THROW_ON_ERROR));
	}

	/** The TLS files now in the service directory, as the digest the running generation was keyed with. */
	private static function materialOnDisk(): string {
		$files = [];
		foreach (SyslogConfiguration::TLS_PARTS as $part) {
			$bytes = PrivateFile::read(SyslogConfiguration::TLS.'.'.$part,16384);
			if ($bytes !== null) $files[$part] = $bytes;
		}
		return self::materialDigest($files);
	}

	/** Write the selected files and remove the others (a receiver without TLS keeps none). @param array<string,string> $files */
	private static function placeMaterial(array $files): void {
		foreach (SyslogConfiguration::TLS_PARTS as $part) {
			$path = SyslogConfiguration::TLS.'.'.$part;
			if (isset($files[$part])) PrivateFile::replace($path,$files[$part]);
			elseif (@lstat($path) !== false && !unlink($path)) throw new RuntimeException('Cannot remove the unused Syslog-ng TLS file.');
		}
	}
	private static function config(string $key): string { return self::RUN.'/'.$key.'.conf'; }

	private static function intent(): ?string {
		$bytes = PrivateFile::read(self::RUN.'/intent',65);
		if ($bytes !== null && !preg_match('/\A[0-9a-f]{64}\n\z/',$bytes)) throw new RuntimeException('Invalid Syslog-ng process receipt.');
		if ($bytes === null && (@lstat(self::RUN.'/child.pid') !== false || @lstat(self::CONTROL) !== false)) {
			throw new RuntimeException('An unconfirmed process or control socket occupies the Syslog-ng service directory.');
		}
		return $bytes === null ? null : trim($bytes);
	}

	private static function process(PrivateServiceState $state, string $key): SupervisedDaemon {
		return new SupervisedDaemon($state,self::BINARY,['-F','-f',self::config($key),'--persist-file='.self::RUN.'/persist',
			'--pidfile='.self::RUN.'/native.pid','--control='.self::CONTROL],processTitle:self::BINARY);
	}

	/**
	 * Listening inet and inet6 sockets in sockstat's naming: an unspecified IPv6 address is the dual-stack `46` protocol on `*`.
	 * @return list<array{string,string,int,string,string}> user, command, pid, protocol, local endpoint
	 */
	private static function listeners(NetworkFacts $facts): array {
		$rows = [];
		foreach (['inet','inet6'] as $kind) {
			foreach ($facts->sockets($kind) as $socket) {
				if ($socket['listening'] !== true) continue;
				$address = $socket['local']['address'];
				$proto = $kind === 'inet6' && $address === '' ? substr($socket['proto'],0,-1).'46' : $socket['proto'];
				$local = ($address === '' ? '*' : ($kind === 'inet6' ? "[$address]" : $address)).':'.$socket['local']['port'];
				$rows[] = [$socket['user'],$socket['command'],$socket['pid'],$proto,$local];
			}
		}
		return $rows;
	}

	public static function sockets(SyslogPolicy $policy, ?int $pid, bool $preflight=false, NetworkFacts $facts=new SystemInfo()): bool {
		$protocol = $policy->settings['protocol'] === 'udp' ? 'udp' : 'tcp';
		$port = $policy->settings['port'];
		$expected = $seen = [];
		foreach ($policy->listeners as $row) $expected[$row['address'].':'.$port] = true;
		foreach (self::listeners($facts) as [$user,$name,$owner,$proto,$local]) {
			if ($pid !== null && $owner === $pid) {
				if ($preflight) continue;
				if ($name !== 'syslog-ng' || $user !== 'root' || $proto !== $protocol.'4' || !isset($expected[$local])) return false;
				$seen[$local] = true;
			} elseif (in_array($proto,[$protocol.'4',$protocol.'46'],true)
				&& (isset($expected[$local]) || in_array($local,['*:'.$port,'0.0.0.0:'.$port,'[::]:'.$port],true))) {
				if ($preflight) throw new DomainException('Another service owns a selected Syslog-ng address and port.');
				return false;
			}
		}
		if ($preflight) return true;
		$control = false;
		foreach ($facts->sockets('unix') as $socket) {
			if ($socket['connected'] !== false) continue;
			if ($pid !== null && $socket['pid'] === $pid) {
				if ($socket['user'] !== 'root' || $socket['command'] !== 'syslog-ng' || $socket['local'] !== self::CONTROL) return false;
				$control = true;
			} elseif ($socket['local'] === self::CONTROL) return false;
		}
		return $pid !== null && count($seen) === count($expected) && $control;
	}

	private static function retire(PrivateServiceState $state, string $key, NetworkFacts $facts=new SystemInfo()): void {
		self::process($state,$key)->stop();
		foreach ($facts->sockets('unix') as $socket) if ($socket['connected'] === false
			&& $socket['local'] === self::CONTROL) throw new RuntimeException('The Syslog-ng control socket is still in use.');
		foreach ([self::CONTROL=>0140000,self::RUN.'/native.pid'=>0100000] as $path=>$type) {
			clearstatcache(true,$path);
			$st = @lstat($path);
			if ($st === false) continue;
			if (($st['mode'] & 0170000) !== $type || $st['uid'] !== 0 || $st['nlink'] !== 1 || !unlink($path)) {
				throw new RuntimeException('Cannot release a foreign Syslog-ng runtime entry.');
			}
		}
		if (PrivateFile::read(self::config($key),131072) !== null && !unlink(self::config($key))) throw new RuntimeException('Cannot retire the old receiver configuration.');
		if (!unlink(self::RUN.'/intent')) throw new RuntimeException('Cannot retire the Syslog-ng process receipt.');
	}

	private static function verified(PrivateServiceState $state, ?SyslogPolicy $approved, bool $withArchives=false): ?array {
		if (($key=self::intent()) === null || ($pid=self::process($state,$key)->pid()) === null) return null;
		if (!$approved?->settings['enabled'] || self::generation($approved,self::materialOnDisk()) !== $key || PrivateFile::read(self::config($key),131072) !== SyslogConfiguration::render($approved)
			|| !self::sockets($approved,$pid)) throw new RuntimeException('The running receiver differs from the approved listeners or configuration.');
		$storage = new SyslogStorage($approved);
		return $withArchives ? $storage->currentSet() : $storage->current();
	}

	public function observed(?SyslogPolicy $approved): ?array {
		if (PrivateServiceState::absent(self::RUN)) return null;
		$state = new PrivateServiceState(self::RUN);
		return $state->exclusive(static fn(): ?array => self::verified($state,$approved));
	}

	public function observedSet(?SyslogPolicy $approved): ?array {
		if (PrivateServiceState::absent(self::RUN)) return null;
		$state = new PrivateServiceState(self::RUN);
		return $state->exclusive(static fn(): ?array => self::verified($state,$approved,true));
	}

	/** @param array<string,string> $material certificate, key and authority of the TLS receiver (see TlsMaterial) */
	public function reconcile(?SyslogPolicy $desired, array $material = []): void {
		if (!$desired?->settings['enabled'] && PrivateServiceState::absent(self::RUN)) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($state,$desired,$material): void {
			$old = self::intent();
			$pid = $old === null ? null : self::process($state,$old)->pid();
			if (!$desired?->settings['enabled']) {
				if ($old !== null) self::retire($state,$old);
				self::placeMaterial([]);
				return;
			}
			self::sockets($desired,$pid,true);
			$key = self::generation($desired,self::materialDigest($material));
			$file = self::config($key);
			$config = SyslogConfiguration::render($desired);
			$storage = new SyslogStorage($desired);
			if ($old !== null && $storage->interrupted()) {
				self::retire($state,$old);
				$old = $pid = null;
			}
			$storage->prepare();
			$existing = PrivateFile::read($file,131072);
			if ($existing !== null && $existing !== $config) throw new RuntimeException('The private receiver configuration changed.');
			if ($old === $key && $pid !== null && $existing === $config && self::sockets($desired,$pid)) return;
			if ($old === $key) { self::retire($state,$old); $old = null; }
			self::placeMaterial($material);
			PrivateFile::replace($file,$config);
			$checked = CommandOutput::read(['/usr/bin/timeout','-k','1','8',self::BINARY,'-s','-f',$file],16384,self::ENV);
			if ($checked->exitCode !== 0) throw new RuntimeException('The native syslog-ng syntax check rejected the approved configuration.');
			if ($old !== null) self::retire($state,$old);
			PrivateFile::replace(self::RUN.'/intent',$key."\n");
			self::process($state,$key)->start(static fn(int $owned): bool => self::sockets($desired,$owned),environment:self::ENV);
		});
	}

	public function rotate(SyslogPolicy $approved, bool $force): void {
		if (PrivateServiceState::absent(self::RUN)) return;
		$state = new PrivateServiceState(self::RUN);
		$state->exclusive(static function() use ($state,$approved,$force): void {
			if (self::verified($state,$approved) !== null) (new SyslogStorage($approved))->rotate($force);
		});
	}
}
