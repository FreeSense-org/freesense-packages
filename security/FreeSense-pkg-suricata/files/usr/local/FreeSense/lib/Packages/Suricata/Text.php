<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use FreeSense\Firewall\Aliases\AddressAliases;

/** Pure text rules shared by the pages, the saved configuration and the rule tools. */
final class Text {
	/** A list name: pass list, suppress list or SID list. */
	public static function listName(string $name): bool {
		return preg_match('/\A[A-Za-z][A-Za-z0-9_.-]{0,47}\z/D', $name) === 1;
	}

	/** An HTTPS URL without credentials or control characters, at most 512 bytes. */
	public static function httpsUrl(string $url): bool {
		$parts = strlen($url) <= 512 && preg_match('/\A[\x21-\x7e]+\z/D', $url) === 1 ? parse_url($url) : false;
		return is_array($parts) && ($parts['scheme'] ?? '') === 'https' && ($parts['host'] ?? '') !== '' && !isset($parts['user']) && !isset($parts['pass'])
			&& preg_match('/\A[A-Za-z0-9.-]+\z/D', $parts['host']) === 1;
	}

	/** `HH:MM` on a 24-hour clock, returned in that form, or null. */
	public static function clock(string $time): ?string {
		return preg_match('/\A([01][0-9]|2[0-3]):([0-5][0-9])\z/D', $time) === 1 ? $time : null;
	}

	/** `gid:sid` of a rule. */
	public static function sidKey(string $key): bool {
		return preg_match('/\A[0-9]{1,6}:[0-9]{1,10}\z/D', $key) === 1;
	}

	/** Canonical address or network, or null. */
	public static function address(string $text): ?string {
		return AddressAliases::canonicalLiteral(trim($text));
	}

	/** Non-empty trimmed lines. @return list<string> */
	public static function lines(string $text): array {
		return array_values(array_filter(array_map('trim', preg_split('/\R/', $text) ?: []), static fn(string $l): bool => $l !== ''));
	}

	/** A file name below a log or rules directory: no path, no leading dot. */
	public static function fileName(string $name): bool {
		return preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,95}\z/D', $name) === 1;
	}

	/** A bare socket name: a file name without a slash or a `..`; empty means the default. */
	public static function socketName(string $name): bool {
		return $name === '' || (self::fileName($name) && !str_contains($name, '..'));
	}

	/** A directory below the package log directory (`/var/log/suricata/...`): plain segments only, no `.` or `..`; empty means the default. */
	public static function logSubdirectory(string $path): bool {
		$prefix = Paths::LOG_DIR . '/';
		if ($path === '') return true;
		if (!str_starts_with($path, $prefix) || strlen($path) > 256) return false;
		return array_all(explode('/', substr($path, strlen($prefix))), static fn(string $s): bool => self::fileName($s) && !str_contains($s, '..'));
	}

	/** One line of a rule action word. */
	public static function action(string $action): bool {
		return in_array($action, ['alert', 'drop', 'reject', 'pass'], true);
	}
}
