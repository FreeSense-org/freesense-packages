<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/** Text rules of the Web Gateway: pure functions over the operator's lists, addresses and expert directives. */
final class Rules {
	/** Directives the package owns: listeners, includes, helpers, runtime identity, PID handling and the terminal access rule. */
	private const string PROTECTED = '(?:include|http_port|https_port|cache_effective_(?:user|group)|pid_filename|chroot|'
		. '[a-z_]*_program|external_acl_type|logfile_daemon|auth_param\s+\S+\s+program|'
		. 'http_access\s+(?:allow|deny)\s+all)';
	private const string SCHEDULE = '/\A[A-Za-z][A-Za-z0-9_-]*\|[SMTWHFA]+\|(?:[01][0-9]|2[0-3]):[0-5][0-9]-(?:[01][0-9]|2[0-3]):[0-5][0-9]\z/';

	/** The meaningful lines of a list: comments (whole line or after whitespace) and duplicates removed, order kept. @return list<string> */
	public static function lines(string $text): array {
		$result = [];
		foreach (preg_split('/\R/', $text) ?: [] as $line) {
			$line = trim((string)preg_replace('/\s+#.*\z/', '', $line));
			if ($line !== '' && !str_starts_with($line, '#')) {
				$result[] = $line;
			}
		}
		return array_values(array_unique($result));
	}

	/** A destination domain as Squid's dstdomain wants it (lower case, optional leading dot), or null. */
	public static function domain(string $line): ?string {
		$line = strtolower(trim($line));
		if (preg_match('/\A\.?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\z/', $line) !== 1 || str_contains($line, '..')) {
			return null;
		}
		return $line;
	}

	/** One domain per line, validated, lower-cased and de-duplicated; comments are dropped as in the pinned page. */
	public static function normalizeDomains(string $text, string $field): string {
		$domains = [];
		foreach (self::lines($text) as $line) {
			$domain = self::domain($line);
			if ($domain === null) {
				throw new InvalidField($field, 'Invalid destination domain: ' . $line);
			}
			$domains[$domain] = true;
		}
		return implode("\n", array_keys($domains));
	}

	/** One address or network per line, validated and de-duplicated. */
	public static function normalizeNetworks(string $text, string $field): string {
		$networks = [];
		foreach (self::lines($text) as $line) {
			if (IpLiteral::parse($line) === null) {
				throw new InvalidField($field, 'Invalid address or network: ' . $line);
			}
			$networks[$line] = true;
		}
		return implode("\n", array_keys($networks));
	}

	public static function validSchedule(string $line): bool {
		return preg_match(self::SCHEDULE, $line) === 1;
	}

	public static function validIcapUrl(string $url): bool {
		$parts = parse_url($url);
		return preg_match('/[\r\n\s]/', $url) !== 1 && is_array($parts) && in_array($parts['scheme'] ?? '', ['icap', 'icaps'], true)
			&& ($parts['host'] ?? '') !== '' && ($parts['path'] ?? '') !== '' && !isset($parts['user']) && !isset($parts['pass'])
			&& !isset($parts['query']) && !isset($parts['fragment']) && (!isset($parts['port']) || ($parts['port'] >= 1 && $parts['port'] <= 65535));
	}

	/** An HTTPS feed address without credentials. */
	public static function validFeedUrl(string $url): bool {
		$parts = parse_url($url);
		return preg_match('/[\x00-\x20\x7f]/', $url) !== 1 && is_array($parts) && ($parts['scheme'] ?? '') === 'https' && ($parts['host'] ?? '') !== ''
			&& !isset($parts['user']) && !isset($parts['pass']);
	}

	public static function protectedDirective(string $custom): bool {
		return preg_match('/(^|\R)\s*' . self::PROTECTED . '\b/im', str_replace(["\\\r\n", "\\\n", "\\\r"], '', $custom)) === 1;
	}

	/** A host name (RFC 1123 labels) or an IP address. */
	public static function host(string $value): bool {
		if (IpLiteral::parse($value) !== null && !str_contains($value, '/')) {
			return true;
		}
		return strlen($value) <= 253 && preg_match('/\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z/', $value) === 1;
	}

	/** The network an address belongs to, as `network/bits`, or null when the input is not an address of that family. */
	public static function network(string $address, int $bits): ?string {
		$packed = @inet_pton($address);
		if ($packed === false || $bits < 0 || $bits > 8 * strlen($packed)) {
			return null;
		}
		$mask = '';
		for ($byte = 0; $byte < strlen($packed); ++$byte) {
			$keep = max(0, min(8, $bits - 8 * $byte));
			$mask .= chr((0xff << (8 - $keep)) & 0xff);
		}
		return inet_ntop($packed & $mask) . '/' . $bits;
	}

	/** A value in a Squid directive: quoted, with no way to end the string or the line. */
	public static function quote(string $value): string {
		return '"' . str_replace(["\\", '"', "\r", "\n", "\0"], ["\\\\", '\\"', '', '', ''], $value) . '"';
	}

	public static function family(string $address): int {
		return str_contains($address, ':') ? 6 : 4;
	}

	/** Does `$host` fall under `$rule` (a domain; a leading dot adds its subdomains, as in Squid's dstdomain)? */
	public static function matches(string $host, string $rule): bool {
		if (!str_starts_with($rule, '.')) {
			return $host === $rule;
		}
		$rule = substr($rule, 1);
		return $host === $rule || str_ends_with($host, '.' . $rule);
	}
}
