<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\FactorySeed;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;

final class FactoryExport {
	/** Assemble an installer FAT image from the seed alone, keeping the separate PIN outside the image. */
	public static function image(ControllerVault $vault, string $export, bool $browser = false): string {
		if (!preg_match($browser ? '/\Aweb-factory-[a-f0-9]{32}\z/' : '/\Afactory-[a-f0-9]{32}\z/', $export)) throw new InvalidArgumentException('Choose a Factory export directory name.');
		$directory = $vault->directory . '/' . $export;
		PrivateServiceState::requireDirectory($vault->directory);
		PrivateServiceState::requireDirectory($directory);
		return (new PrivateServiceState($directory))->exclusive(static function () use ($directory): string {
			$seed = PrivateFile::read($directory . '/fleet-join.conf', 65536) ?? throw new RuntimeException('Factory seed unavailable.');
			FactorySeed::parse($seed, time());
			$stage = $directory . '/.media-' . bin2hex(random_bytes(12));
			if (!mkdir($stage, 0700)) throw new RuntimeException('Cannot stage Factory media.');
			try {
				PrivateFile::replace($stage . '/fleet-join.conf', $seed);
				$image = $stage . '.img';
				$result = CommandOutput::read(['/usr/sbin/makefs', '-t', 'msdos', '-s', '1440k', '-o', 'fat_type=12,volume_label=FLEET', $image, $stage], 8192);
				if ($result->exitCode !== 0 || !is_file($image) || filesize($image) !== 1474560) throw new RuntimeException('Could not assemble Factory FAT media.');
				$bytes = file_get_contents($image);
				if ($bytes === false || !str_contains($bytes, $seed)) throw new RuntimeException('Factory media verification failed.');
				$path = $directory . '/fleet.img';
				PrivateFile::replace($path, $bytes);
				return $path;
			} finally {
				if (is_file($stage . '.img')) unlink($stage . '.img');
				if (is_file($stage . '/fleet-join.conf')) unlink($stage . '/fleet-join.conf');
				rmdir($stage);
			}
		});
	}

	/** Under the vault lock, reclaim only Fleet-managed web exports. Console exports have separate custody. */
	public static function prune(ControllerVault $vault, array $db, int $now): void {
		$live = [];
		foreach ($db['invitations'] as $inv) {
			if (isset($inv['export']) && $inv['state'] === 'open' && $inv['expires'] >= $now) $live[$inv['export']] = true;
		}
		foreach (glob($vault->directory . '/web-factory-*', GLOB_ONLYDIR) ?: [] as $dir) {
			$name = basename($dir);
			if (isset($live[$name]) || !preg_match('/\Aweb-factory-[a-f0-9]{32}\z/', $name)) continue;
			PrivateServiceState::requireDirectory($dir);
			// A browser image and every browser download acquire the outer vault lock first.
			foreach (['fleet-join.conf','user-data','operator-code','fleet.img','service.lock'] as $file) {
				$path = $dir . '/' . $file;
				if (is_file($path) && !is_link($path) && !unlink($path)) throw new RuntimeException('Cannot retire Factory export.');
			}
			if (count(scandir($dir)) === 2 && !rmdir($dir)) throw new RuntimeException('Cannot retire empty Factory export.');
		}
	}

	/** Secret output goes to a private per-device directory; callers receive paths only. */
	public static function write(string $directory, #[\SensitiveParameter] array $record, string $mode): array {
		$key = $record['key'];
		if (!in_array($mode, ['attended', 'pin', 'unattended'], true)) throw new InvalidArgumentException('Choose a Factory enrollment mode.');
		$separate = null;
		$record['mode'] = $mode;
		if ($mode !== 'unattended') {
			unset($record['key']);
			$separate = $key;
		}
		if ($mode === 'pin') {
			if (!sodium_crypto_aead_aes256gcm_is_available()) throw new RuntimeException('PIN export requires native AES-GCM support.');
			$alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
			$separate = '';
			for ($i = 0; $i < 20; $i++) $separate .= $alphabet[random_int(0, strlen($alphabet) - 1)];
			$salt = random_bytes(16);
			$nonce = random_bytes(12);
			$derived = hash_pbkdf2('sha256', $separate, $salt, 200000, 32, true);
			$cipher = sodium_crypto_aead_aes256gcm_encrypt($key, 'FreeSense-Fleet-Seed-v1', $nonce, $derived);
			sodium_memzero($derived);
			$record['sealed_key'] = ['salt' => base64_encode($salt), 'nonce' => base64_encode($nonce),
				'tag' => base64_encode(substr($cipher, -16)), 'data' => base64_encode(substr($cipher, 0, -16))];
		}
		$json = json_encode($record, JSON_THROW_ON_ERROR);
		FactorySeed::parse($json, time());
		if (!mkdir($directory, 0700)) throw new RuntimeException('Could not create the private Factory export.');
		PrivateFile::replace($directory . '/fleet-join.conf', $json);
		PrivateFile::replace($directory . '/user-data', "#cloud-config\n" . json_encode(['freesense' => ['fleet' => $record]], JSON_THROW_ON_ERROR) . "\n");
		$result = ['seed' => $directory . '/fleet-join.conf', 'cloudInit' => $directory . '/user-data'];
		if ($separate !== null) {
			PrivateFile::replace($directory . '/operator-code', $separate . "\n");
			$result['operatorCode'] = $directory . '/operator-code';
		}
		return $result;
	}
}
