<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

/** A typed recovery key (160 bits, FRK- plus eight groups of four Crockford characters) that seals the controller master key. */
final class RecoveryKey {
	private const string ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
	private const string CONTEXT = 'FreeSense-Fleet-Recovery-v2';
	private const string MAGIC = 'FRE2';

	public static function generate(?string $bytes = null): string {
		$bytes ??= random_bytes(20);
		$bits = '';
		foreach (str_split($bytes) as $char) $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
		$text = '';
		foreach (str_split($bits, 5) as $chunk) $text .= self::ALPHABET[bindec($chunk)];
		return 'FRK-' . implode('-', str_split($text, 4));
	}

	/** The 20 bytes behind a typed key. Spaces, dashes and case are forgiven, and O, I and L read as 0, 1 and 1. */
	public static function bytes(string $typed): ?string {
		$text = strtoupper((string)preg_replace('/[\s-]+/', '', $typed));
		$text = (string)preg_replace('/\AFRK/', '', $text);
		$text = strtr($text, ['O' => '0', 'I' => '1', 'L' => '1']);
		if (!preg_match('/\A[0-9A-HJKMNP-TV-Z]{32}\z/', $text)) return null;
		$bits = '';
		foreach (str_split($text) as $char) $bits .= str_pad(decbin((int)strpos(self::ALPHABET, $char)), 5, '0', STR_PAD_LEFT);
		$bytes = '';
		foreach (str_split($bits, 8) as $byte) $bytes .= chr(bindec($byte));
		return $bytes;
	}

	private static function wrap(string $bytes): string {
		return hash_hkdf('sha256', $bytes, SODIUM_CRYPTO_SECRETBOX_KEYBYTES, self::CONTEXT);
	}

	/** The envelope holds the master key; any copy of the sealed state plus the key restores a controller. */
	public static function seal(#[\SensitiveParameter] string $master, #[\SensitiveParameter] string $bytes): string {
		$nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
		return self::MAGIC . $nonce . sodium_crypto_secretbox($master, $nonce, self::wrap($bytes));
	}

	public static function open(string $envelope, #[\SensitiveParameter] string $bytes): ?string {
		$header = 4 + SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
		if (!str_starts_with($envelope, self::MAGIC) || strlen($envelope) !== $header + SODIUM_CRYPTO_SECRETBOX_KEYBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) return null;
		$master = sodium_crypto_secretbox_open(substr($envelope, $header), substr($envelope, 4, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), self::wrap($bytes));
		return $master === false ? null : $master;
	}
}
