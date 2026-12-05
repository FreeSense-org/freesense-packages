<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZeroTier;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use InvalidArgumentException;
use RuntimeException;

/** The fixed zerotier-cli commands the page needs. Arguments are validated and passed as an argument vector, never through a shell. */
final readonly class ZeroTierCli {
	public const string BINARY = '/usr/local/bin/zerotier-cli';
	/** The per-network consent switches of zerotier-cli set, in the order of the 1.2 page. */
	public const array OPTIONS = ['allowManaged', 'allowGlobal', 'allowDefault', 'allowDNS'];

	/** @param Closure(list<string>): CommandOutput|null $run */
	public function __construct(private ?Closure $run = null) {}

	public static function validNetwork(string $id): bool {
		return preg_match('/\A[0-9a-f]{16}\z/', $id) === 1;
	}

	/** At most $limit bytes of a daemon-supplied text, cut at a character boundary; invalid UTF-8 gives an empty text. */
	private static function clip(string $text, int $limit): string {
		$text = substr($text, 0, $limit);
		while ($text !== '' && preg_match('//u', $text) !== 1 && strlen($text) > $limit - 4) {
			$text = substr($text, 0, -1);
		}
		return preg_match('//u', $text) === 1 ? $text : '';
	}

	private function json(array $arguments): array {
		$reply = ($this->run ?? new GuardedCommand())([self::BINARY, '-j', ...$arguments]);
		if ($reply->exitCode !== 0) {
			throw new RuntimeException('ZeroTier did not answer. Check that the service is running.');
		}
		$data = json_decode($reply->stdout, true);
		if (!is_array($data)) {
			throw new RuntimeException('ZeroTier returned an unreadable answer.');
		}
		return $data;
	}

	private function plain(array $arguments): void {
		$reply = ($this->run ?? new GuardedCommand())([self::BINARY, ...$arguments]);
		if ($reply->exitCode !== 0) {
			throw new RuntimeException('ZeroTier refused the change.');
		}
	}

	/** @return array{address:string,online:bool,version:string} */
	public function info(): array {
		$info = $this->json(['info']);
		return ['address' => is_string($info['address'] ?? null) && preg_match('/\A[0-9a-f]{10}\z/', $info['address']) ? $info['address'] : '',
			'online' => ($info['online'] ?? false) === true,
			'version' => is_string($info['version'] ?? null) && preg_match('/\A[0-9A-Za-z.+-]{1,32}\z/', $info['version']) ? $info['version'] : ''];
	}

	/** @return list<array<string,mixed>> */
	public function networks(): array {
		$rows = [];
		foreach ($this->json(['listnetworks']) as $network) {
			if (!is_array($network) || !is_string($network['nwid'] ?? null) || !self::validNetwork($network['nwid'])) {
				continue;
			}
			$text = static fn(string $key, int $limit): string => is_string($network[$key] ?? null) ? self::clip($network[$key], 0, $limit) : '';
			$rows[] = ['id' => $network['nwid'], 'name' => $text('name', 128), 'status' => $text('status', 32), 'type' => $text('type', 32),
				'device' => $text('portDeviceName', 32), 'mac' => $text('mac', 32),
				'addresses' => array_values(array_filter(array_map('strval', array_filter((array)($network['assignedAddresses'] ?? []), 'is_scalar')),
					static fn(string $address): bool => strlen($address) <= 64)),
				'routes' => array_values(array_filter(array_map(static fn(mixed $route): string => is_array($route) && is_string($route['target'] ?? null)
					? $route['target'] . (is_string($route['via'] ?? null) ? ' via ' . $route['via'] : '') : '', (array)($network['routes'] ?? [])))),
				...array_combine(self::OPTIONS, array_map(static fn(string $name): bool => ($network[$name] ?? false) === true, self::OPTIONS))];
		}
		return $rows;
	}

	/** @return list<array{address:string,role:string,latency:?int,paths:list<array{address:string,preferred:bool}>}> */
	public function peers(): array {
		$rows = [];
		foreach ($this->json(['listpeers']) as $peer) {
			if (!is_array($peer)) {
				continue;
			}
			$paths = [];
			foreach ((array)($peer['paths'] ?? []) as $path) {
				if (is_array($path) && is_string($path['address'] ?? null) && strlen($path['address']) <= 64) {
					$paths[] = ['address' => $path['address'], 'preferred' => ($path['preferred'] ?? false) === true];
				}
			}
			$rows[] = ['address' => is_string($peer['address'] ?? null) ? self::clip($peer['address'], 0, 16) : '',
				'role' => is_string($peer['role'] ?? null) ? self::clip($peer['role'], 0, 16) : '',
				'latency' => is_int($peer['latency'] ?? null) && $peer['latency'] >= 0 ? $peer['latency'] : null, 'paths' => $paths];
		}
		return $rows;
	}

	public function join(string $network): void {
		if (!self::validNetwork($network)) {
			throw new InvalidArgumentException('The network ID must be 16 hexadecimal characters.');
		}
		$this->plain(['join', $network]);
	}

	public function leave(string $network): void {
		if (!self::validNetwork($network)) {
			throw new InvalidArgumentException('The network ID must be 16 hexadecimal characters.');
		}
		$this->plain(['leave', $network]);
	}

	public function consent(string $network, array $flags): void {
		if (!self::validNetwork($network) || array_keys($flags) !== self::OPTIONS) {
			throw new InvalidArgumentException('Invalid ZeroTier consent change.');
		}
		foreach (self::OPTIONS as $option) {
			$this->plain(['set', $network, $option . '=' . ($flags[$option] === true ? '1' : '0')]);
		}
	}
}
