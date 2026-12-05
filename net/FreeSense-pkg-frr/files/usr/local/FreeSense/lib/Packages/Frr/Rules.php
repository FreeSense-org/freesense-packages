<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

/** Text rules for values that end up in the FRR configuration. Nothing with a control character or a quote reaches the file. */
final class Rules {
	private const array WELL_KNOWN = ['internet', 'no-export', 'no-advertise', 'local-as', 'graceful-shutdown', 'accept-own'];

	public static function ipv4(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
	}

	public static function ip(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP) !== false;
	}

	/** A CIDR network whose address and prefix are valid (host bits may be set, as FRR accepts them). */
	public static function network(string $value, int $family = 0): bool {
		if (substr_count($value, '/') !== 1) {
			return false;
		}
		[$address, $length] = explode('/', $value);
		if (!ctype_digit($length) || (strlen($length) > 1 && $length[0] === '0')) {
			return false;
		}
		$v4 = self::ipv4($address);
		$v6 = !$v4 && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
		return ($v4 && ($family === 0 || $family === 4) && (int)$length <= 32) || ($v6 && ($family === 0 || $family === 6) && (int)$length <= 128);
	}

	public static function asn(string $value): bool {
		if (preg_match('/\A[1-9][0-9]{0,9}\z/', $value) === 1) {
			return (int)$value <= 4294967295;
		}
		return preg_match('/\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z/', $value, $part) === 1 && (int)$part[1] <= 65535 && (int)$part[2] <= 65535 && $value !== '0.0';
	}

	public static function word(string $value): bool {
		return preg_match('/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z/', $value) === 1;
	}

	public static function area(string $value): bool {
		return (ctype_digit($value) && strlen($value) <= 10 && (int)$value <= 4294967295) || self::ipv4($value);
	}

	/** A line of printable text; the quote and backslash are refused where the value is wrapped in quotes. */
	public static function printable(string $value, bool $quoted = false): bool {
		return preg_match('/\A[^\x00-\x1f\x7f]*\z/u', $value) === 1 && (!$quoted || !preg_match('/["\\\\]/', $value));
	}

	private static function asList(string $value): bool {
		$parts = preg_split('/ +/', $value);
		return $parts !== false && array_all($parts, static fn(string $item): bool => self::asn($item));
	}

	private static function community(string $item): bool {
		return in_array($item, self::WELL_KNOWN, true) || preg_match('/\A[0-9]{1,10}\z/', $item) === 1
			|| (preg_match('/\A([0-9]{1,5}):([0-9]{1,5})\z/', $item, $part) === 1 && (int)$part[1] <= 65535 && (int)$part[2] <= 65535);
	}

	/** @return ?string the problem, or null when the value passes the named rule */
	public static function check(string $rule, string $value): ?string {
		return match ($rule) {
			'' => self::printable($value) ? null : 'Enter a single line of text.',
			'printable' => self::printable($value, true) ? null : 'Enter a single line of text without quotes.',
			'ip' => self::ip($value) ? null : 'Enter an IP address.',
			'ipv4' => self::ipv4($value) ? null : 'Enter an IPv4 address.',
			'net4' => self::network($value, 4) ? null : 'Enter an IPv4 network such as 192.0.2.0/24.',
			'net6' => self::network($value, 6) ? null : 'Enter an IPv6 network such as 2001:db8::/32.',
			'netany' => self::network($value) || self::ip($value) ? null : 'Enter a network such as 192.0.2.0/24 or an address.',
			'word' => self::word($value) ? null : 'Use letters, digits, dots, hyphens and underscores, starting with a letter or digit.',
			'asn' => self::asn($value) ? null : 'Enter an AS number (1-4294967295 or asdot x.y).',
			'asnpeer' => self::asn($value) || in_array($value, ['internal', 'external'], true) ? null : 'Enter an AS number, internal or external.',
			'aslist' => self::asList($value) ? null : 'Enter AS numbers separated by spaces.',
			'area' => self::area($value) ? null : 'Enter an area as a number or an IPv4 address.',
			'cluster' => (ctype_digit($value) && strlen($value) <= 10 && (int)$value <= 4294967295 && (int)$value > 0) || self::ipv4($value) ? null : 'Enter a number or an IPv4 address.',
			'host' => self::ip($value) || preg_match('/\A[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z/', $value) === 1 ? null : 'Enter an address or host name.',
			'path' => preg_match('~\A/[A-Za-z0-9_./-]{1,254}\z~', $value) === 1 && !str_contains($value, '..') ? null : 'Enter an absolute file path.',
			'peer' => self::ip($value) || self::word($value) ? null : 'Enter an IP address or a peer group name.',
			'password' => preg_match('/\A[\x21-\x7e]+\z/', $value) === 1 && !strpbrk($value, '"\\\\') ? null : 'Use printable characters without spaces, quotes or backslashes.',
			'regex' => self::printable($value, true) && trim($value) !== '' ? null : 'Enter a regular expression without quotes.',
			'communities' => array_all(preg_split('/ +/', $value) ?: [''], self::community(...)) ? null : 'Enter communities such as 65000:100 or no-export, separated by spaces.',
			'communityentry' => self::printable($value, true) && trim($value) !== '' ? null : 'Enter a community or expression.',
			default => 'Unknown rule.',
		};
	}
}
