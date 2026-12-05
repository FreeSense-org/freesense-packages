<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use FreeSense\System\Native\{NetworkFacts,SystemInfo};
use RuntimeException;

/** ntopng and its Redis database: two supervised processes of one approval, started together and stopped in the reverse order. */
final readonly class NtopngRuntime {
	private const string RUN = '/var/run/freesense-ntopng';
	private const string NTOPNG = '/usr/local/bin/ntopng';
	private const string REDIS = '/usr/local/bin/redis-server';
	private const string REDIS_CLI = '/usr/local/bin/redis-cli';
	private const array REDIS_ARGUMENTS = [...NtopngConfiguration::REDIS_ARGUMENTS,'--set-proc-title','no'];
	private Closure $redis;

	/** @param ?Closure(list<string>,string): array{int,string} $redis runs redis-cli with the given standard input; returns status and output */
	public function __construct(private NtopngSecrets $secrets, ?Closure $redis = null, private NetworkFacts $network = new SystemInfo()) {
		$this->redis = $redis ?? static function(array $argv, string $input): array {
			$process = proc_open($argv,[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes,'/',['PATH'=>'/bin:/usr/bin:/usr/local/bin','LC_ALL'=>'C']);
			if (!is_resource($process)) return [1,''];
			fwrite($pipes[0],$input);
			fclose($pipes[0]);
			$output = (string)stream_get_contents($pipes[1],1048576);
			fclose($pipes[1]);
			return [proc_close($process),$output];
		};
	}

	private static function control(bool $create): ?PrivateServiceState {
		if (!$create && @lstat(self::RUN) === false) return null;
		return new PrivateServiceState(self::RUN);
	}

	private static function sub(PrivateServiceState $control, string $name): PrivateServiceState {
		return new PrivateServiceState($control->directory.'/'.$name);
	}

	private static function redisProcess(PrivateServiceState $control): SupervisedDaemon {
		return new SupervisedDaemon(self::sub($control,'redis'),self::REDIS,self::REDIS_ARGUMENTS,user:'ntopng');
	}

	private static function ntopngProcess(PrivateServiceState $control): SupervisedDaemon {
		return new SupervisedDaemon(self::sub($control,'ntopng'),self::NTOPNG,[$control->directory.'/ntopng.conf'],selfDropUser:'ntopng');
	}

	private static function intent(PrivateServiceState $control): ?array {
		$bytes = PrivateFile::read($control->directory.'/intent.json',256);
		if ($bytes === null) return null;
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['digest'] || !is_string($row['digest']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['digest'])) {
			throw new RuntimeException('Invalid ntopng process receipt.');
		}
		return $row;
	}

	private static function accountId(): int {
		$result = CommandOutput::read(['/usr/bin/id','-u','ntopng'],32);
		$uid = trim($result->stdout);
		if ($result->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,8}\z/',$uid)) throw new RuntimeException('The ntopng service account is unavailable.');
		return (int)$uid;
	}

	private static function requireDataDirectory(int $uid): void {
		$path = NtopngConfiguration::DATA_DIR;
		if (@lstat($path) === false && (!mkdir($path,0700,true) || !chown($path,$uid))) throw new RuntimeException('Cannot create the ntopng data directory.');
		clearstatcache(true,$path);
		$stat = lstat($path);
		if (!$stat || realpath($path) !== $path || $stat['uid'] !== $uid || ($stat['mode'] & 0177777) !== 0040700) {
			throw new RuntimeException('The ntopng data directory has an unexpected owner or mode.');
		}
	}

	/** The WebUI certificate as ntopng's fixed file name expects it, readable by the ntopng account only. */
	private static function writeCertificate(?string $pem, int $uid): void {
		$path = NtopngConfiguration::CERT_FILE;
		if ($pem === null) {
			if (@lstat($path) !== false && !unlink($path)) throw new RuntimeException('Cannot remove the previous ntopng certificate.');
			return;
		}
		if (!is_dir(dirname($path)) && !mkdir(dirname($path),0755,true)) throw new RuntimeException('Cannot create the ntopng certificate directory.');
		PrivateFile::replace($path,$pem);
		if (!chown($path,$uid) || !chmod($path,0400)) throw new RuntimeException('Cannot secure the ntopng certificate.');
	}

	/** Every listening TCP socket of the process, as "address:port" with the wildcard written `*`. */
	private function listening(int $pid): array {
		$found = [];
		foreach (['inet','inet6'] as $family) {
			foreach ($this->network->sockets($family) as $socket) {
				if ($socket['listening'] !== true || !str_starts_with($socket['proto'],'tcp')) continue;
				if ($socket['pid'] !== $pid) continue;
				$v6 = str_ends_with($socket['proto'],'6');
				$address = $socket['local']['address'];
				$found[] = ($address === '' ? '*' : ($v6 ? '['.$address.']' : $address)).':'.$socket['local']['port'];
			}
		}
		sort($found);
		return $found;
	}

	/** Whether another process holds a port the service needs (a stale daemon would answer in its place). */
	private function foreignOwner(array $ports, int $pid): bool {
		foreach (['inet','inet6'] as $family) {
			foreach ($this->network->sockets($family) as $socket) {
				if ($socket['listening'] === true && $socket['pid'] !== $pid && in_array($socket['local']['port'],$ports,true) && str_starts_with($socket['proto'],'tcp')) return true;
			}
		}
		return false;
	}

	private function redisReady(int $pid): bool {
		$sockets = array_filter($this->listening($pid),static fn(string $s): bool => str_ends_with($s,':6379'));
		return $sockets !== [] && array_diff($sockets,['127.0.0.1:6379','[::1]:6379']) === [];
	}

	private function webReady(NtopngPolicy $policy, int $pid): bool {
		$expected = NtopngConfiguration::listen($policy);
		$sockets = array_filter($this->listening($pid),static fn(string $s): bool => str_ends_with($s,':'.NtopngPolicy::PORT));
		$wildcard = str_starts_with($expected,'0.0.0.0:') ? ['*:'.NtopngPolicy::PORT] : (str_starts_with($expected,'[::]:') ? ['*:'.NtopngPolicy::PORT,'[::]:'.NtopngPolicy::PORT] : []);
		return $sockets !== [] && array_diff($sockets,[$expected,...$wildcard]) === [] && !$this->foreignOwner([NtopngPolicy::PORT],$pid);
	}

	private static function digest(NtopngPolicy $policy, string $config, ?string $certificate, string $secrets): string {
		return hash('sha256',json_encode([$policy->record(),$config,$certificate !== null ? hash('sha256',$certificate) : null,$secrets],JSON_THROW_ON_ERROR));
	}

	private function secretDigest(NtopngPolicy $policy): string {
		return hash('sha256',$this->secrets->read($policy->settings['passwordRef'],'pw'));
	}

	/** @param ?string $certificate the WebUI certificate chain and key, or null for ntopng's own */
	public function observed(?NtopngPolicy $approved, ?string $certificate): bool {
		$control = self::control(false);
		if ($control === null) return false;
		return $control->exclusive(function() use ($control,$approved,$certificate): bool {
			$redis = self::redisProcess($control)->pid();
			$web = self::ntopngProcess($control)->pid();
			$intent = self::intent($control);
			if ($redis === null && $web === null) return false;
			if ($redis === null || $web === null || $intent === null || !$approved?->settings['enabled']) {
				throw new RuntimeException('ntopng and its Redis database are not running together as approved.');
			}
			$config = NtopngConfiguration::render($approved);
			if (!hash_equals($intent['digest'],self::digest($approved,$config,$certificate,$this->secretDigest($approved)))
				|| PrivateFile::read($control->directory.'/ntopng.conf',65536) !== $config || !$this->redisReady($redis) || !$this->webReady($approved,$web)) {
				throw new RuntimeException('The running ntopng differs from its approved policy and listeners.');
			}
			return true;
		});
	}

	private function seedPassword(NtopngPolicy $policy): void {
		$hash = $this->secrets->read($policy->settings['passwordRef'],'pw');
		$cli = [self::REDIS_CLI,'-h','127.0.0.1'];
		foreach ([[[...$cli,'-x','SET','ntopng.user.admin.password'],$hash],[[...$cli,'SET','ntopng.user.admin.group','administrator'],''],
			[[...$cli,'SET','ntopng.prefs.admin_password_changed','1'],''],[[...$cli,'SAVE'],'']] as [$argv,$input]) {
			if (($this->redis)($argv,$input)[0] !== 0) throw new RuntimeException('Cannot set the ntopng admin password in Redis.');
		}
	}

	private function startRedis(PrivateServiceState $control, int $uid): void {
		self::requireDataDirectory($uid);
		$process = self::redisProcess($control);
		if ($process->pid() !== null) return;
		$process->start(fn(int $pid): bool => $this->redisReady($pid));
	}

	private function stopAll(PrivateServiceState $control): void {
		foreach ([self::ntopngProcess($control),self::redisProcess($control)] as $process) $process->stop(20);
		foreach (['ntopng.conf','intent.json'] as $name) {
			$path = $control->directory.'/'.$name;
			if (@lstat($path) !== false && !unlink($path)) throw new RuntimeException('Cannot retire the ntopng process record.');
		}
	}

	public function reconcile(?NtopngPolicy $target, ?string $certificate = null): void {
		$enabled = $target?->settings['enabled'] ?? false;
		$control = self::control($enabled);
		if ($control === null) return;
		$control->exclusive(function() use ($control,$target,$certificate,$enabled): void {
			if (!$enabled) { $this->stopAll($control); return; }
			$config = NtopngConfiguration::render($target);
			$digest = self::digest($target,$config,$certificate,$this->secretDigest($target));
			$intent = self::intent($control);
			$web = self::ntopngProcess($control)->pid();
			$redis = self::redisProcess($control)->pid();
			if ($web !== null && $redis !== null && $intent !== null && hash_equals($intent['digest'],$digest) && $this->webReady($target,$web) && $this->redisReady($redis)) return;
			$this->stopAll($control);
			$uid = self::accountId();
			self::requireDataDirectory($uid);
			self::writeCertificate($certificate,$uid);
			PrivateFile::replace($control->directory.'/ntopng.conf',$config);
			PrivateFile::replace($control->directory.'/intent.json',json_encode(['digest'=>$digest],JSON_THROW_ON_ERROR)."\n");
			$this->startRedis($control,$uid);
			$this->seedPassword($target);
			self::ntopngProcess($control)->start(fn(int $pid): bool => $this->webReady($target,$pid));
		});
	}

	/** Remove the traffic data and alerts: the Redis cache keys, the databases and round robin files, then the empty directories. */
	public function deleteData(): void {
		$control = self::control(true);
		$control->exclusive(function() use ($control): void {
			$this->stopAll($control);
			$uid = self::accountId();
			$this->startRedis($control,$uid);
			try {
				[$status,$keys] = ($this->redis)([self::REDIS_CLI,'-h','127.0.0.1','--scan','--pattern','*.cache.*'],'');
				if ($status !== 0) throw new RuntimeException('Cannot read the ntopng cache keys.');
				foreach (array_chunk(array_filter(explode("\n",$keys),static fn(string $key): bool => $key !== ''),100) as $batch) {
					if (($this->redis)([self::REDIS_CLI,'-h','127.0.0.1','DEL',...$batch],'')[0] !== 0) throw new RuntimeException('Cannot delete the ntopng cache keys.');
				}
				($this->redis)([self::REDIS_CLI,'-h','127.0.0.1','SAVE'],'');
			} finally {
				self::redisProcess($control)->stop(20);
			}
			self::removeTree(NtopngConfiguration::DATA_DIR,static fn(string $name): bool => str_ends_with($name,'.db') || str_ends_with($name,'.rrd'),false);
		});
	}

	/** Remove the data directory's content: every database, preference and customization. */
	public function reset(): void {
		$control = self::control(true);
		$control->exclusive(function() use ($control): void {
			$this->stopAll($control);
			self::removeTree(NtopngConfiguration::DATA_DIR,static fn(string $name): bool => true,true);
		});
	}

	/** Delete matching files below a directory (never following links), then the directories left empty; the root itself stays. */
	public static function removeTree(string $root, Closure $match, bool $everything): void {
		if (@lstat($root) === false) return;
		$iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root,\FilesystemIterator::SKIP_DOTS),\RecursiveIteratorIterator::CHILD_FIRST);
		foreach ($iterator as $entry) {
			if ($entry->isDir() && !$entry->isLink()) {
				if ($everything || (new \FilesystemIterator($entry->getPathname()))->valid() === false) @rmdir($entry->getPathname());
			} elseif ($everything || $match($entry->getFilename())) {
				if (!unlink($entry->getPathname())) throw new RuntimeException('Cannot remove an ntopng data file.');
			}
		}
	}
}
