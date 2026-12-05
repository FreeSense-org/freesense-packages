<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** Bounded private controller state, including invitation proofs and callback credentials. */
final readonly class ControllerVault {
	public string $directory;
	public const int LIMIT = 2097152;

	public function __construct(string $configDir) {
		$this->directory = dirname($configDir) . '/fleet-controller';
	}

	private static function initial(): array {
		return ['version'=>1,'next'=>16,'invitations'=>[],'requests'=>[],'nodes'=>[]];
	}

	public function transaction(Closure $operation): mixed {
		return $this->access($operation, true);
	}

	/** Read-only views may project expiry without provisioning or rewriting the vault. */
	public function inspect(Closure $operation): mixed {
		foreach (['master.key', 'database.bin', 'initialized'] as $name) {
			$path = $this->directory . '/' . $name;
			clearstatcache(true, $path);
			if (file_exists($path) || is_link($path)) return $this->access($operation, false);
		}
		$empty = self::initial();
		return $operation($empty);
	}

	private function access(Closure $operation, bool $write): mixed {
		return (new PrivateServiceState($this->directory))->exclusive(function () use ($operation, $write): mixed {
			$path = $this->directory . '/database.bin';
			$master = $this->read('master.key',32);
			$cipher = $this->read('database.bin',self::LIMIT);
			$initialized = $this->read('initialized',16);
			if ($initialized!==null && ($initialized!=="1\n" || $master===null || $cipher===null)) throw new RuntimeException('Restore the complete Fleet controller vault.');
			if (!$write && $master === null && $cipher === null) {
				$empty = self::initial();
				return $operation($empty);
			}
			if ($master === null && $cipher === null) {
				$master = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
				PrivateFile::replace($this->directory . '/master.key',$master);
			}
			if ($master === null || strlen($master) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) throw new RuntimeException('The Fleet controller master key is unavailable.');
			$before = null;
			if ($cipher !== null) {
				if (strlen($cipher) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) throw new RuntimeException('Invalid Fleet controller database.');
				$before = sodium_crypto_secretbox_open(substr($cipher,24),substr($cipher,0,24),$master);
				if ($before === false) throw new RuntimeException('The Fleet controller database failed authentication.');
			}
			$db = $before === null ? self::initial() : json_decode($before,true,12,JSON_THROW_ON_ERROR);
			if (!is_array($db) || ($db['version'] ?? null) !== 1 || !is_array($db['invitations'] ?? null) || !is_array($db['requests'] ?? null)
				|| !is_array($db['nodes'] ?? null) || !is_int($db['next'] ?? null)) throw new RuntimeException('Invalid Fleet controller state.');
			$result = $operation($db);
			if (!$write) return $result;
			$after = json_encode($db,JSON_THROW_ON_ERROR);
			if ($before !== $after) {
				if (strlen($after) > self::LIMIT-40) throw new RuntimeException('The Fleet controller database reached its storage limit.');
				$nonce = random_bytes(24);
				PrivateFile::replace($path,$nonce.sodium_crypto_secretbox($after,$nonce,$master));
			}
			if ($initialized===null) PrivateFile::replace($this->directory.'/initialized',"1\n");
			return $result;
		});
	}

	/**
	 * Install recovered controller state into an empty vault. A pending marker guards the writes, so an interrupted restore leaves
	 * a vault that is refused rather than half used.
	 * @param array<string,string> $files master.key, database.bin and signing.pem, plus any backup-<id>.bin blobs
	 */
	public function restore(array $files): void {
		(new PrivateServiceState($this->directory))->exclusive(function () use ($files): void {
			if (strlen($files['master.key'] ?? '') !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES || !isset($files['database.bin'], $files['signing.pem'], $files['recovery.env'])) throw new RuntimeException('The recovered Fleet state is incomplete.');
			ksort($files, SORT_STRING);
			$hashes = [];
			foreach ($files as $name => $bytes) {
				if (!is_string($name) || !preg_match('/\A(?:master\.key|database\.bin|signing\.pem|recovery\.env|backup-[a-f0-9]{32}\.bin)\z/', $name)) throw new RuntimeException('Unexpected recovered Fleet file.');
				$hashes[$name] = hash('sha256', $bytes);
			}
			// A pending marker keeps readers out and only lets the same restore resume.
			$pending = 'restore:' . hash('sha256', json_encode($hashes, JSON_THROW_ON_ERROR));
			$marker = $this->read('initialized', 80);
			if ($marker !== $pending) {
				foreach (['initialized', ...array_keys($files)] as $name) {
					$path = $this->directory . '/' . $name;
					clearstatcache(true, $path);
					if (file_exists($path) || is_link($path)) throw new \DomainException('This controller already holds Fleet state. Recover onto a controller that has none.');
				}
				PrivateFile::replace($this->directory . '/initialized', $pending);
			}
			foreach ($files as $name => $bytes) PrivateFile::replace($this->directory . '/' . $name, $bytes);
			PrivateFile::replace($this->directory . '/initialized', "1\n");
		});
	}

	public function read(string $name, int $limit): ?string {
		if (!preg_match('/\A[a-z][a-z0-9.-]{0,78}\z/',$name)) throw new RuntimeException('Invalid Fleet storage name.');
		$path = $this->directory . '/' . $name;
		clearstatcache(true,$path);
		if (!file_exists($path) && !is_link($path)) return null;
		$stat = lstat($path);
		if (!$stat || realpath($path) !== $path || $stat['mode'] !== 0100600 || $stat['uid'] !== 0 || $stat['gid'] !== 0 || $stat['nlink'] !== 1
			|| $stat['size'] < 1 || $stat['size'] > $limit) throw new RuntimeException('The controller requires private root-owned files.');
		$data=file_get_contents($path,length:$limit+1);
		if (!is_string($data) || strlen($data) !== $stat['size']) throw new RuntimeException('The private Fleet controller file changed.');
		return $data;
	}
}
