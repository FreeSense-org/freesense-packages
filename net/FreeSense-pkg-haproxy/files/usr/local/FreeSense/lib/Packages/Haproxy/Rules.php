<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/** The text rules of the HAProxy forms. Each returns the problem sentence, or null when the value is acceptable. */
final class Rules {
	public static function ip(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP) !== false;
	}

	public static function ipv4(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
	}

	public static function ipv6(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
	}

	public static function hostname(string $value): bool {
		return strlen($value) <= 253 && preg_match('/\A(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?\z/', $value) === 1;
	}

	/** A server address may carry a protocol prefix (`ipv4@`, `ipv6@`, `udp4@`, `udp6@`, `unix@`), as haproxy writes it. */
	public static function serverAddress(string $value): bool {
		$prefix = '';
		if (str_contains($value, '@')) {
			[$prefix, $value] = explode('@', $value, 2);
			if (!in_array($prefix, ['ipv4', 'ipv6', 'udp4', 'udp6', 'unix'], true)) {
				return false;
			}
		}
		return $prefix === 'unix' ? $value !== '' : self::ip(preg_replace('/%[A-Za-z0-9._-]+\z/', '', $value) ?? $value) || self::hostname($value);
	}

	public static function port(string $value): bool {
		return preg_match('/\A[0-9]{1,5}\z/', $value) === 1 && (int)$value >= 1 && (int)$value <= 65535;
	}

	/** One entry of a port list: a number, an inclusive range `a:b` or `a-b`, or the name of a port alias. */
	public static function portOrAlias(string $value): bool {
		if (self::port($value)) {
			return true;
		}
		if (preg_match('/\A([0-9]{1,5})[:-]([0-9]{1,5})\z/', $value, $range) === 1) {
			return self::port($range[1]) && self::port($range[2]) && (int)$range[1] <= (int)$range[2];
		}
		return preg_match('/\A[A-Za-z][A-Za-z0-9_]{0,31}\z/', $value) === 1;
	}

	/** @return ?string the problem with `$value` under the named rule */
	public static function check(string $rule, string $value): ?string {
		if (preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $value) === 1) {
			return 'Enter one line of text.';
		}
		return match ($rule) {
			'name' => preg_match('/\A[A-Za-z0-9._-]+\z/', $value) === 1 ? null : "The field 'Name' contains invalid characters.",
			'filename' => preg_match('/\A[A-Za-z][A-Za-z0-9._-]*\z/', $value) === 1 ? null : "The field 'Name' contains invalid characters. Use only: a-zA-Z0-9.-_ and start with a letter",
			'token' => preg_match('/\A[^\s]+\z/', $value) === 1 ? null : 'Enter a value without spaces.',
			'time' => preg_match('/\A[0-9]+(?:us|ms|s|m|h|d)?\z/', $value) === 1 ? null : 'Enter a number, optionally with the unit us, ms, s, m, h or d.',
			'size' => preg_match('/\A[0-9]+[kKmMgG]?\z/', $value) === 1 ? null : 'Enter a number, optionally with the suffix k, m or g.',
			'errorcodes' => preg_match('/\A[0-9]{3}(?:,[0-9]{3})*\z/', $value) === 1 ? null : 'Enter error codes separated by commas.',
			'ports' => array_all(explode(',', $value), static fn(string $port): bool => self::portOrAlias(trim($port))) ? null : 'Enter port numbers or port aliases separated by commas.',
			'statsuser' => preg_match('/[^a-zA-Z0-9!-\/;-~ ]/', $value) === 1 ? "The field 'Stats Username' contains invalid characters." : null,
			'statspass' => preg_match('/[^a-zA-Z0-9!-~ ]/', $value) === 1 ? "The field 'Stats Password' contains invalid characters." : null,
			'statsnode' => preg_match('/[^a-zA-Z0-9\-_]/', $value) === 1 ? "The field 'Stats Node' contains invalid characters. Should be a string with digits(0-9), letters(A-Z, a-z), hyphen(-) or underscode(_)" : null,
			default => null,
		};
	}
}
