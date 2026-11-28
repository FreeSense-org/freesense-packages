<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use FreeSense\Config\JsonInput;
use FreeSense\Config\PrivateFile;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Immutable key files live beside the protected package backup, outside config.xml. */
final readonly class IdentityStore {
	public function __construct(private string $directory, private string $wg = '/usr/bin/wg') {}

	public function createIdentity(): array {
		$private = $this->native('genkey');
		$public = $this->publicKey($private);
		return ['keyRef' => $this->createKey($private), 'publicKey' => $public];
	}

	public function publicKey(#[\SensitiveParameter] string $private): string {
		self::requireKey($private);
		return $this->native('pubkey', $private);
	}

	public function createKey(#[\SensitiveParameter] string $key): string {
		$ref = bin2hex(random_bytes(16));
		$this->install($ref, $key);
		return $ref;
	}

	public function install(string $ref, #[\SensitiveParameter] string $key): void {
		self::requireKey($key);
		$this->ensureDirectory();
		$path = $this->path($ref);
		if (@lstat($path) !== false) {
			if (!hash_equals($this->read($ref), $key)) {
				throw new RuntimeException('The key reference conflicts with an existing identity.');
			}
			return;
		}
		PrivateFile::replace($path, $key . "\n");
	}

	public function verifiedPath(string $ref, ?string $expectedPublic = null): string {
		$key = $this->read($ref);
		if ($expectedPublic !== null && !hash_equals($expectedPublic, $this->publicKey($key))) {
			throw new RuntimeException('The saved tunnel identity differs from its private key.');
		}
		return $this->path($ref);
	}

	public function read(string $ref): string {
		$key = $this->privateContents($this->path($ref), 45);
		if (strlen($key) !== 45 || !str_ends_with($key, "\n")) {
			throw new RuntimeException('Invalid stored WireGuard key.');
		}
		$key = substr($key, 0, -1);
		self::requireKey($key);
		return $key;
	}

	/** Called under the configuration lock, against the already durable references. */
	public function retire(array $keep): void {
		if (@lstat($this->directory) === false) {
			return;
		}
		$this->requireDirectory();
		$needed = array_fill_keys($keep, true);
		$files = new \FilesystemIterator($this->directory, \FilesystemIterator::SKIP_DOTS);
		foreach ($files as $file) {
			$name = $file->getFilename();
			if (preg_match('/\A([a-f0-9]{32})\.key\z/D', $name, $m) && !isset($needed[$m[1]])) {
				$this->privateContents($file->getPathname(), 45);
				if (!unlink($file->getPathname())) {
					throw new RuntimeException('Could not retire an obsolete WireGuard key.');
				}
			}
		}
	}

	public function backup(#[\SensitiveParameter] array $bundle): void {
		$this->ensureDirectory();
		$path = $this->directory . '/backup.json';
		if (@lstat($path) !== false) {
			$this->privateContents($path, 262144);
		}
		PrivateFile::replace($path, json_encode($bundle, JSON_THROW_ON_ERROR));
	}

	public function readBackup(): array {
		$data = $this->privateContents($this->directory . '/backup.json', 262144);
		try {
			$object = JsonInput::decode($data, 262144);
		} catch (\InvalidArgumentException) {
			throw new RuntimeException('Invalid private WireGuard backup.');
		}
		if (!$object instanceof \stdClass || !($object->keys ?? null) instanceof \stdClass
			|| !($object->catalog ?? null) instanceof \stdClass || !is_array($object->catalog->peers ?? null)) {
			throw new RuntimeException('Invalid private WireGuard backup.');
		}
		return json_decode($data, true, 16, JSON_THROW_ON_ERROR);
	}

	private function path(string $ref): string {
		if (!TextFormat::Identifier128->accepts($ref)) {
			throw new RuntimeException('Invalid private WireGuard key reference.');
		}
		return $this->directory . '/' . $ref . '.key';
	}

	private function ensureDirectory(): void {
		if (@lstat($this->directory) === false) {
			if (!@mkdir($this->directory, 0700) && !is_dir($this->directory)) {
				throw new RuntimeException('Could not create the WireGuard key directory.');
			}
			$parent = fopen(dirname($this->directory), 'rb');
			if ($parent === false) {
				throw new RuntimeException('Could not confirm the WireGuard key directory.');
			}
			try {
				if (!fsync($parent)) {
					throw new RuntimeException('Could not persist the WireGuard key directory.');
				}
			} finally {
				fclose($parent);
			}
		}
		$this->requireDirectory();
	}

	private function requireDirectory(): void {
		clearstatcache(true, $this->directory);
		$parent = dirname($this->directory);
		if (realpath($this->directory) !== $this->directory || !is_dir($this->directory)
			|| fileowner($this->directory) !== 0 || (fileperms($this->directory) & 0777) !== 0700
			|| fileowner($parent) !== 0 || (fileperms($parent) & 0022) !== 0) {
			throw new RuntimeException('WireGuard needs a protected root-owned key directory.');
		}
	}

	private function privateContents(string $path, int $bound): string {
		$this->requireDirectory();
		clearstatcache(true, $path);
		$stat = @lstat($path);
		if (!$stat || ($stat['mode'] & 0177777) !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1 || $stat['size'] > $bound) {
			throw new RuntimeException('A private root-owned WireGuard file is unavailable.');
		}
		$file = @fopen($path, 'rbe');
		if ($file === false) {
			throw new RuntimeException('Could not read private WireGuard storage.');
		}
		try {
			$open = fstat($file);
			if (!$open || $open['ino'] !== $stat['ino'] || $open['dev'] !== $stat['dev']) {
				throw new RuntimeException('Private WireGuard storage changed.');
			}
			$data = stream_get_contents($file, $bound + 1);
			return is_string($data) && strlen($data) <= $bound ? $data : throw new RuntimeException('Oversized private WireGuard file.');
		} finally {
			fclose($file);
		}
	}

	private static function requireKey(#[\SensitiveParameter] string $key): void {
		if (!TextFormat::Key32->accepts($key)) {
			throw new RuntimeException('Invalid WireGuard key material.');
		}
	}

	private function native(string $operation, #[\SensitiveParameter] ?string $key = null): string {
		if (!is_executable($this->wg) || realpath($this->wg) !== $this->wg) {
			throw new RuntimeException('The native WireGuard key utility is unavailable.');
		}
		$proc = proc_open([$this->wg, $operation], [0=>['pipe','r'], 1=>['pipe','w'], 2=>['file','/dev/null','w']],
			$pipes, '/', ['PATH'=>'/bin:/usr/bin:/usr/local/bin', 'LC_ALL'=>'C']);
		if ($proc === false) {
			throw new RuntimeException('Could not run the native WireGuard key utility.');
		}
		try {
			$sent = $key === null || fwrite($pipes[0], $key . "\n") === 45;
			fclose($pipes[0]);
			$result = stream_get_contents($pipes[1], 46);
		} finally {
			foreach ($pipes as $pipe) {
				if (is_resource($pipe)) {
					fclose($pipe);
				}
			}
			$code = proc_close($proc);
		}
		if (!$sent || $code !== 0 || !is_string($result) || strlen($result) !== 45 || $result[44] !== "\n") {
			throw new RuntimeException('The native WireGuard key operation failed.');
		}
		$value = substr($result, 0, -1);
		self::requireKey($value);
		return $value;
	}
}
