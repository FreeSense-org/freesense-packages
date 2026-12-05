<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\RawGate;
use FreeSense\System\{CommandOutput,PrivateServiceState,RestartingProcess,SupervisedDaemon};
use FreeSense\System\Native\{NetworkFacts,SystemInfo};
use RuntimeException;

final readonly class TelegrafRuntime {
	private const string RUN = TelegrafWriter::DIRECTORY;
	private const string BINARY = '/usr/local/bin/telegraf';
	private const array ENVIRONMENT = ['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin','LC_ALL'=>'C','HOME'=>'/var/empty'];
	private TelegrafConfiguration $config;

	public function __construct(ConfigurationStore $store, ?RawGate $gate = null) { $this->config = new TelegrafConfiguration(new TelegrafCredentials($store),$gate); }

	private static function state(bool $create): ?PrivateServiceState {
		if (@lstat(self::RUN) === false) {
			if (!$create) return null;
			if (!mkdir(self::RUN,0711) || !chmod(self::RUN,0711)) throw new RuntimeException('Cannot create the telemetry directory.');
		}
		$st = lstat(self::RUN);
		if (!$st || realpath(self::RUN) !== self::RUN || $st['uid'] !== 0 || $st['gid'] !== 0 || ($st['mode'] & 0177777) !== 0040711) {
			throw new RuntimeException('Unsafe telemetry directory ownership.');
		}
		return new PrivateServiceState(self::RUN . '/control');
	}

	private static function intent(PrivateServiceState $state, string $name): ?array {
		$bytes = PrivateFile::read($state->directory . '/' . $name . '.json', 512);
		if ($bytes === null) return null;
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || !in_array(array_keys($row),[['instance','policy','config','group'],['instance','policy','config','group','writer']],true)
			|| (array_key_exists('writer',$row) && (!is_string($row['writer']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['writer'])))
			|| !is_string($row['instance'])
			|| !preg_match('/\A[0-9a-f]{32}\z/',$row['instance']) || !is_int($row['group']) || $row['group'] < 1
			|| !is_string($row['policy']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['policy'])
			|| !is_string($row['config']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['config'])) throw new RuntimeException('Invalid telemetry process receipt.');
		return $row;
	}

	private static function process(PrivateServiceState $state, array $intent): RestartingProcess {
		return new RestartingProcess($state,'freesense-telegraf-' . $intent['instance'],self::BINARY,
			['--quiet','--config',self::path($intent)],'telegraf',self::ENVIRONMENT);
	}

	private static function path(array $intent, string $part = 'config'): string {
		return $part === 'writer' ? TelegrafWriter::target($intent['instance']) : self::RUN . '/agent-' . $intent['instance'] . '.conf';
	}
	/** The generation digest; it also tells whether confirmed raw content went into the file, so a later confirmation renders a new generation. */
	private static function digest(TelegrafPolicy $policy, bool $raw = false): string {
		return hash('sha256',json_encode($policy->record() + ($raw ? ['rawRendered'=>true] : []),JSON_THROW_ON_ERROR));
	}
	private static function group(): int {
		$result = CommandOutput::read(['/usr/bin/id','-g','telegraf'],32);
		if ($result->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,9}\z/',$id=trim($result->stdout))) throw new RuntimeException('The private telemetry account is unavailable.');
		return (int)$id;
	}

	private static function statusFile(array $intent, string $part, bool $partial): ?array {
		$file = self::path($intent,$part);
		clearstatcache(true,$file);
		$st = @lstat($file);
		if ($st === false) return null;
		$mode = $st['mode'] & 0177777;
		$complete = $mode === 0100440 && $st['gid'] === $intent['group'];
		$writing = $partial && in_array($st['gid'],[0,$intent['group']],true) && ($mode === 0100600 || ($st['size'] === 0 && $mode === 0100644));
		if (realpath($file) !== $file || $st['uid'] !== 0 || $st['nlink'] !== 1 || (!$complete && !$writing)) throw new RuntimeException('Unsafe telemetry input ownership.');
		return $st;
	}

	private static function intact(array $intent): bool {
		foreach (array_intersect(['config','writer'],array_keys($intent)) as $part) {
			$st = self::statusFile($intent,$part,false);
			if ($st === null || $st['size'] > 65536 || !hash_equals($intent[$part],hash_file('sha256',self::path($intent,$part)))) return false;
		}
		return true;
	}

	private static function forget(PrivateServiceState $state, string $name, array $intent, bool $removeFile): void {
		if ($removeFile) foreach (array_intersect(['writer','config'],array_keys($intent)) as $part) {
			if (self::statusFile($intent,$part,$name === 'pending') === null) continue;
			$path = self::path($intent,$part);
			if ($part === 'writer') TelegrafWriter::retire($path);
			elseif (!unlink($path)) throw new RuntimeException('Cannot retire a private telemetry input.');
		}
		if (!unlink($state->directory . '/' . $name . '.json')) throw new RuntimeException('Cannot retire the telemetry process receipt.');
	}

	private static function writeInput(array $intent, string $part, #[\SensitiveParameter] string $contents): void {
		$path = self::path($intent,$part);
		$handle = fopen($path,'xb');
		if (!$handle) throw new RuntimeException('Cannot stage the private telemetry input.');
		try {
			if (!chmod($path,0600) || fwrite($handle,$contents) !== strlen($contents) || !fsync($handle)
				|| !chgrp($path,$intent['group']) || !chmod($path,0440)) throw new RuntimeException('Cannot secure the private telemetry input.');
		} finally { fclose($handle); }
	}

	private static function prepare(array $intent, #[\SensitiveParameter] array $files): void {
		foreach ($files as $part=>$contents) self::writeInput($intent,$part,$contents);
		if (!self::intact($intent)) throw new RuntimeException('Telemetry input readback failed.');
		// Stock config check parses the registered plugins as the approved non-root account. Its diagnostics can contain private values.
		$command = SupervisedDaemon::isolatedArguments(['/usr/bin/timeout','-k','1','8','/usr/sbin/chroot','-u','telegraf','-g','telegraf','-G','telegraf','/',
			self::BINARY,'config','check','--config',self::path($intent)]);
		$null = ['file','/dev/null','w'];
		$check = proc_open($command,[0=>['file','/dev/null','r'],1=>$null,2=>$null],$pipes,'/',self::ENVIRONMENT);
		if (!is_resource($check) || proc_close($check) !== 0) throw new RuntimeException('The native telemetry validator rejected the proposed configuration.');
	}

	/** The worker owns no listening inet, inet6 or unix socket. */
	public static function closed(int $pid, NetworkFacts $facts = new SystemInfo()): bool {
		foreach (['inet','inet6'] as $family) {
			foreach ($facts->sockets($family) as $socket) {
				if ($socket['listening'] === true && $socket['pid'] === $pid) return false;
			}
		}
		foreach ($facts->sockets('unix') as $socket) {
			if ($socket['connected'] === false && $socket['pid'] === $pid) return false;
		}
		return true;
	}

	public function observe(?TelegrafPolicy $approved): bool {
		$state = self::state(false);
		if ($state === null) return false;
		return $state->exclusive(static function() use ($state,$approved): bool {
			$active = self::intent($state,'active');
			if ($active === null) return false;
			$pid = self::process($state,$active)->pid();
			if ($pid === null) return false;
			if (!$approved?->record()['enabled'] || !in_array($active['policy'],[self::digest($approved),self::digest($approved,true)],true)
				|| !self::intact($active) || !self::closed($pid)) throw new RuntimeException('The telemetry worker differs from its approved generation.');
			return true;
		});
	}

	public function reconcile(?TelegrafPolicy $desired): void {
		$enabled = $desired?->record()['enabled'] ?? false;
		$state = self::state($enabled);
		if ($state === null) return;
		$state->exclusive(function() use ($state,$desired,$enabled): void {
			$active = self::intent($state,'active');
			$pending = self::intent($state,'pending');
			if ($pending !== null) self::forget($state,'pending',$pending,$pending !== $active);
			if ($active === null && (@lstat($state->directory . '/supervisor.pid') !== false || @lstat($state->directory . '/child.pid') !== false)) {
				throw new RuntimeException('An unconfirmed telemetry process owns the service directory.');
			}
			$process = $active === null ? null : self::process($state,$active);
			$pid = $process?->pid();
			if (!$enabled) {
				if ($process !== null) { $process->stop(12); self::forget($state,'active',$active,true); }
				return;
			}
			$digest = self::digest($desired,$this->config->rawRendered($desired));
			if ($active !== null && $active['policy'] === $digest && self::intact($active) && $pid !== null && self::closed($pid)) return;
			$instance = bin2hex(random_bytes(16));
			$files = ['config'=>$this->config->render($desired,$instance)];
			$writer = $this->config->writer($desired);
			if ($writer !== null) {
				if (!is_executable('/usr/local/bin/curl') || !is_readable('/usr/local/libexec/freesense-telegraf-write')) throw new RuntimeException(
					'The protected Influx writer is unavailable.');
				$files['writer'] = $writer;
			}
			$next = ['instance'=>$instance,'policy'=>$digest,'config'=>hash('sha256',$files['config']),'group'=>self::group()];
			if (isset($files['writer'])) $next['writer'] = hash('sha256',$files['writer']);
			foreach (array_keys($files) as $part) {
				if (@lstat(self::path($next,$part)) !== false) throw new RuntimeException('The telemetry generation is already in use.');
			}
			$receipt = json_encode($next,JSON_THROW_ON_ERROR) . "\n";
			PrivateFile::replace($state->directory . '/pending.json',$receipt);
			try { self::prepare($next,$files); }
			catch (\Throwable $failure) { self::forget($state,'pending',$next,true); throw $failure; }
			if ($process !== null) { $process->stop(12); self::forget($state,'active',$active,true); }
			PrivateFile::replace($state->directory . '/active.json',$receipt);
			self::forget($state,'pending',$next,false);
			self::process($state,$next)->start(self::closed(...));
		});
	}
}
