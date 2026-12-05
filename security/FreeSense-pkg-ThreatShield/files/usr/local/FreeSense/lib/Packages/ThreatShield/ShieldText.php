<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

/** Pure checks and conversions of the operator's text: domains, address lists, upstreams and schedules. */
final class ShieldText {
	public const array DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

	/** Non-empty trimmed lines. */
	public static function lines(string $text): array {
		return array_values(array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', $text) ?: []), static fn(string $line): bool => $line !== ''));
	}

	/** Non-empty items separated by white space or commas, without repeats. */
	public static function items(string $text): array {
		return array_values(array_unique(array_filter(preg_split('/[\s,]+/', $text) ?: [], static fn(string $item): bool => $item !== '')));
	}

	/** The lower-case host name of "example.com", "*.example.com", "||example.com^", a URL or an IDN; null when it is none of these. */
	public static function domain(string $value): ?string {
		$value = strtolower(trim($value));
		if ($value === '') return null;
		if (preg_match('#^[a-z][a-z0-9+.-]*://#', $value) === 1) {
			$host = parse_url($value, PHP_URL_HOST);
			if (!is_string($host)) return null;
			$value = $host;
		}
		$value = (string)preg_replace(['/^@@/', '/^\|\|?/', '/\^.*$/', '/^\*\./'], '', $value);
		$value = rtrim($value, '.');
		if ($value === '') return null;
		if (preg_match('/[^\x20-\x7e]/', $value) === 1 && function_exists('idn_to_ascii')) {
			$ascii = idn_to_ascii($value, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
			if (!is_string($ascii)) return null;
			$value = $ascii;
		}
		$label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
		return strlen($value) <= 253 && preg_match("/^$label(?:\\.$label)*$/", $value) === 1 ? $value : null;
	}

	/** Index of the allowlist entry that already allows the domain, or null. */
	public static function allowedBy(array $entries, string $domain): ?int {
		foreach ($entries as $index => $entry) {
			$name = $entry['domain'] ?? '';
			if ($name === $domain) return $index;
			if (($entry['subdomains'] ?? true) && $name !== '' && str_ends_with($domain, '.' . $name)) return $index;
		}
		return null;
	}

	/** AdGuard rules of the enabled entries; `$important` lets an allow beat every block rule, those of the lists included. */
	public static function allowRules(array $entries): array {
		$rules = [];
		foreach ($entries as $entry) {
			if (!($entry['enabled'] ?? true)) continue;
			$name = self::domain((string)($entry['domain'] ?? ''));
			if ($name !== null) $rules[] = (($entry['subdomains'] ?? true) ? '@@||' : '@@|') . $name . '^$important';
		}
		return array_values(array_unique($rules));
	}

	/** A client identifier: IP address, network or host name. */
	public static function clientId(string $value): bool {
		if (filter_var($value, FILTER_VALIDATE_IP) !== false) return true;
		if (preg_match('#\A([0-9a-fA-F:.]+)/(\d{1,3})\z#', $value, $m) === 1) {
			$ip = filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 32 : (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 128 : 0);
			return $ip > 0 && (int)$m[2] <= $ip;
		}
		return preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z/', $value) === 1 && self::domain($value) === $value;
	}

	/** An upstream resolver: a plain address, tls://, quic://, https://, sdns://, h3:// or a "[/domain/]" scoped one. */
	public static function upstream(string $value): bool {
		if (preg_match('#\A\[/[^\s/\]]*(?:/[^\s/\]]+)*/\](.+)\z#', $value, $m) === 1) {
			$value = $m[1];
		}
		if (preg_match('#\A(?:https|h3|tls|quic|tcp|udp)://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/\S*)?\z#', $value) === 1) return true;
		if (preg_match('#\A(?:https|h3|tls|quic|tcp|udp)://\[[0-9a-fA-F:]+\](?::\d{1,5})?(?:/\S*)?\z#', $value) === 1) return true;
		if (preg_match('#\Asdns://[A-Za-z0-9_=-]+\z#', $value) === 1) return true;
		if (filter_var($value, FILTER_VALIDATE_IP) !== false) return true;
		if (preg_match('#\A\[([0-9a-fA-F:]+)\](?::\d{1,5})?\z#', $value, $m) === 1) return filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
		return preg_match('#\A(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}\z#', $value, $m) === 1 && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
	}

	public static function clock(string $value, bool $endOfDay = false): bool {
		return preg_match('/\A(?:[01]\d|2[0-3]):[0-5]\d\z/', $value) === 1 || ($endOfDay && $value === '24:00');
	}

	/** A rewrite answer: IP address (A, AAAA) or host name (CNAME). */
	public static function rewriteAnswer(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP) !== false || preg_match('/\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z/i', $value) === 1;
	}

	/** A rewrite domain: a host name, optionally with a wildcard first label. */
	public static function rewriteDomain(string $value): bool {
		return preg_match('/\A(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z/', $value) === 1 && strlen($value) <= 253;
	}

	/** Quote a value as a double-quoted YAML scalar. */
	public static function yaml(string $value): string {
		return '"' . strtr($value, ['\\' => '\\\\', '"' => '\\"', "\n" => '\\n', "\r" => '\\r', "\t" => '\\t']) . '"';
	}

	/** "A rule of the custom rule text is an allow, a block, a hosts line or a comment." */
	public static function ruleKind(string $line): string {
		$line = trim($line);
		return match (true) {
			$line === '' => 'blank',
			$line[0] === '!' || $line[0] === '#' => 'comment',
			str_starts_with($line, '@@') => 'allow',
			preg_match('/\A[0-9a-fA-F:.]+\s+\S/', $line) === 1 => 'hosts',
			default => 'block',
		};
	}
}
