<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/** The controller itself as one sealed file: its encrypted database and signing key, sealed again with the master key. */
final readonly class ControllerSelfBackup {
	public const int KEEP = 3;
	public const int LIMIT = 4194304;
	private const string FORMAT = 'freesense-fleet-self-v2';

	public function __construct(private ControllerVault $vault) {}

	/** @return array{id:string,sha256:string,created:int,bytes:int} */
	public function create(int $now): array {
		$sealed = $this->vault->transaction(function (array &$db) use ($now): string {
			if (!isset($db['identity'])) throw new DomainException('The controller has no Fleet state to back up yet.');
			$master = $this->vault->read('master.key', SODIUM_CRYPTO_SECRETBOX_KEYBYTES) ?? throw new RuntimeException('The controller master key is unavailable.');
			$files = [];
			foreach (['database.bin' => ControllerVault::LIMIT, 'signing.pem' => 1024] as $name => $limit) {
				$files[$name] = base64_encode($this->vault->read($name, $limit) ?? throw new RuntimeException('The controller state is incomplete.'));
			}
			$plain = gzencode(json_encode(['format' => self::FORMAT, 'created' => $now, 'files' => $files], JSON_THROW_ON_ERROR), 6);
			$nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
			return $nonce . sodium_crypto_secretbox($plain, $nonce, $master);
		});
		if (strlen($sealed) > self::LIMIT) throw new RuntimeException('The controller backup is too large to copy.');
		PrivateFile::replace($this->vault->directory . '/' . self::name($now), $sealed);
		foreach (array_slice(self::names($this->vault->directory), self::KEEP) as $old) unlink($this->vault->directory . '/' . $old);
		return ['id' => 'ctl.self.' . $now, 'sha256' => hash('sha256', $sealed), 'created' => $now, 'bytes' => strlen($sealed)];
	}

	public static function name(int $created): string {
		return 'self-' . $created . '.enc';
	}

	/** @return list<string> file names, newest first */
	private static function names(string $directory): array {
		$names = array_map('basename', glob($directory . '/self-*.enc') ?: []);
		$names = array_values(array_filter($names, static fn(string $name): bool => preg_match('/\Aself-[0-9]{1,10}\.enc\z/', $name) === 1));
		rsort($names, SORT_NATURAL);
		return $names;
	}

	/** @return ?array{id:string,sha256:string,created:int,bytes:int} */
	public function latest(): ?array {
		$name = self::names($this->vault->directory)[0] ?? null;
		if ($name === null) return null;
		$sealed = $this->vault->read($name, self::LIMIT) ?? throw new RuntimeException('The controller backup is unavailable.');
		$created = (int)substr($name, 5, -4);
		return ['id' => 'ctl.self.' . $created, 'sha256' => hash('sha256', $sealed), 'created' => $created, 'bytes' => strlen($sealed)];
	}

	/** @return array<string,string> the files to install into an empty vault, without the master key */
	public static function open(string $sealed, #[\SensitiveParameter] string $master): array {
		$nonceSize = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
		if (strlen($sealed) <= $nonceSize + SODIUM_CRYPTO_SECRETBOX_MACBYTES || strlen($master) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) throw new DomainException('The controller backup is not valid.');
		$plain = sodium_crypto_secretbox_open(substr($sealed, $nonceSize), substr($sealed, 0, $nonceSize), $master);
		$json = $plain === false ? false : gzdecode($plain, 16777216);
		$bundle = $json === false ? null : json_decode($json, true, 4);
		if (!is_array($bundle) || ($bundle['format'] ?? null) !== self::FORMAT || !is_array($bundle['files'] ?? null)) throw new DomainException('The controller backup does not match this recovery key.');
		$files = [];
		foreach (['database.bin', 'signing.pem'] as $name) {
			$bytes = is_string($bundle['files'][$name] ?? null) ? base64_decode($bundle['files'][$name], true) : false;
			if ($bytes === false || $bytes === '') throw new DomainException('The controller backup is incomplete.');
			$files[$name] = $bytes;
		}
		return $files;
	}
}
