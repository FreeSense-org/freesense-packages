<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * The two secrets of the page: ntopng keeps the admin password as an MD5 hex digest in its Redis database, so only that digest is stored
 * (never the typed password), and the MaxMind license key. Both live in immutable referenced files outside the XML and the public draft.
 */
final readonly class NtopngSecrets {
	private string $directory;

	public function __construct(ConfigurationStore $store) {
		$this->directory = $store->directory.'/ntopng-secrets';
	}

	/** The pinned rule: at least five characters. */
	public static function validPassword(#[\SensitiveParameter] string $password): bool {
		return strlen($password) >= 5 && strlen($password) <= 128 && preg_match('/\A[\x20-\x7e]+\z/',$password) === 1;
	}

	public static function validKey(#[\SensitiveParameter] string $key): bool {
		return preg_match('/\A[A-Za-z0-9_]{8,128}\z/',$key) === 1;
	}

	/** The check both password fields of the form share. */
	public static function requirePassword(#[\SensitiveParameter] string $password, #[\SensitiveParameter] string $confirmation): void {
		if (!self::validPassword($password)) throw new InvalidField('password','Enter a password of 5 to 128 printable characters.');
		if (!hash_equals($password,$confirmation)) throw new InvalidField('passwordConfirm','The provided passwords did not match.');
	}

	private function path(string $reference, string $kind): string {
		if (!preg_match('/\A[0-9a-f]{32}\z/',$reference) || !in_array($kind,['pw','key'],true)) throw new RuntimeException('Invalid ntopng secret reference.');
		return $this->directory.'/'.$reference.'.'.$kind;
	}

	/** Called under the configuration write lock, before the reference is published. */
	public function install(string $reference, string $kind, #[\SensitiveParameter] string $secret): void {
		$value = $kind === 'pw' ? md5($secret) : (self::validKey($secret) ? $secret : throw new InvalidField('maxmindKey','Enter the MaxMind license key.'));
		$path = $this->path($reference,$kind);
		new PrivateServiceState($this->directory);
		if (@lstat($path) !== false) throw new RuntimeException('The new ntopng secret reference is in use.');
		PrivateFile::replace($path,$value);
	}

	public function read(string $reference, string $kind): string {
		PrivateServiceState::requireDirectory($this->directory);
		$value = PrivateFile::read($this->path($reference,$kind),256) ?? throw new RuntimeException('The approved ntopng secret is unavailable.');
		return $kind === 'pw' && !preg_match('/\A[0-9a-f]{32}\z/',$value) ? throw new RuntimeException('The stored ntopng password digest is invalid.') : $value;
	}

	/** Remove every stored secret (the Reset action and removal without kept data). */
	public function purge(): void {
		if (PrivateServiceState::absent($this->directory)) return;
		PrivateServiceState::requireDirectory($this->directory);
		foreach (glob($this->directory.'/*.{pw,key}',GLOB_BRACE) ?: [] as $file) {
			if (!unlink($file)) throw new RuntimeException('Cannot remove an ntopng secret.');
		}
	}
}
