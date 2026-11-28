<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Select public native fields only. A general dump also contains the interface private key and peer PSKs. */
final class WireGuardStatus {
	public static function stopped(): array {
		return ['running' => false, 'interface' => WireGuardDevice::NAME, 'publicKey' => null, 'listenPort' => null, 'peers' => []];
	}

	private static function show(string $field): string {
		return WireGuardDevice::command(['/usr/bin/wg', 'show', WireGuardDevice::NAME, $field]);
	}

	public static function peers(): array {
		$text = self::show('peers');
		return $text === '' ? [] : explode("\n", $text);
	}

	public static function read(bool $up): array {
		$status = self::stopped();
		$key = self::show('public-key');
		if ($key === '(none)' && (!$up || self::peers() === [])) {
			return $status;
		}
		$port = self::show('listen-port');
		if (!TextFormat::Key32->accepts($key) || !ctype_digit($port) || (int)$port > 65535) {
			throw new RuntimeException('Native WireGuard status is incomplete.');
		}
		$status['running'] = $up && (int)$port > 0;
		$status['publicKey'] = $key;
		$status['listenPort'] = (int)$port;
		$peers = [];
		foreach (self::peers() as $public) {
			if (!TextFormat::Key32->accepts($public) || isset($peers[$public])) {
				throw new RuntimeException('Invalid native WireGuard peer identity.');
			}
			$peers[$public] = ['publicKey' => $public];
		}
		foreach (['endpoints','allowed-ips','persistent-keepalive','latest-handshakes','transfer'] as $field) {
			$text = self::show($field);
			$seen = [];
			foreach ($text === '' ? [] : explode("\n", $text) as $line) {
				[$public,$value] = array_pad(preg_split('/\s+/', $line, 2), 2, '');
				if (!isset($peers[$public]) || isset($seen[$public])) {
					throw new RuntimeException('Native WireGuard peers changed during observation.');
				}
				$seen[$public] = true;
				switch ($field) {
					case 'endpoints':
						$peers[$public]['endpoint'] = $value === '(none)' ? null : $value;
						break;
					case 'allowed-ips':
						$peers[$public]['allowed'] = $value === '(none)' ? [] : preg_split('/[\s,]+/', $value);
						break;
					case 'persistent-keepalive':
						$peers[$public]['keepalive'] = $value === 'off' ? 0 : (int)self::number($value);
						break;
					case 'latest-handshakes':
						$peers[$public]['lastHandshake'] = (int)self::number($value);
						break;
					case 'transfer':
						[$rx,$tx] = array_pad(preg_split('/\s+/', $value), 2, '');
						$peers[$public]['received'] = self::number($rx);
						$peers[$public]['sent'] = self::number($tx);
						break;
				}
			}
			if (count($seen) !== count($peers)) {
				throw new RuntimeException('Native WireGuard peer observations are incomplete.');
			}
		}
		$status['peers'] = array_values($peers);
		return $status;
	}

	private static function number(string $value): string {
		if (!preg_match('/\A[0-9]{1,20}\z/', $value)) {
			throw new RuntimeException('Invalid native WireGuard counter.');
		}
		return $value;
	}

}
