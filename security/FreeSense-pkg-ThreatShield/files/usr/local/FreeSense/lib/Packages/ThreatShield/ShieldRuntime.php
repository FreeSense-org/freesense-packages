<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

/** The AdGuard Home process of Threat Shield: its private directories, configuration file and supervised daemon. FreeBSD only. */
final class ShieldRuntime {
	public const string STATE = '/var/run/freesense-threatshield';
	public const string BINARY = '/usr/local/bin/AdGuardHome';
	public const string CONFIG_DIR = '/usr/local/etc/threatshield';
	public const string CONFIG = self::CONFIG_DIR . '/AdGuardHome.yaml';
	public const string DB = '/var/db/threatshield';
	public const string FILTERS = self::DB . '/data/userfilters';
	public const string FEED_STATUS = self::DB . '/feed_status.json';
	public const string PAUSE = self::DB . '/pause.json';

	private static function directories(): void {
		foreach ([self::CONFIG_DIR, self::DB, self::DB . '/data', self::FILTERS] as $directory) {
			if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
				throw new RuntimeException('Cannot create the Threat Shield directories.');
			}
		}
	}

	private function daemon(PrivateServiceState $state): SupervisedDaemon {
		return new SupervisedDaemon($state, self::BINARY, ['--no-check-update', '-c', self::CONFIG, '-w', self::DB]);
	}

	/** Install the configuration only when AdGuard Home accepts it. */
	public function writeConfig(string $yaml): void {
		self::directories();
		$candidate = self::CONFIG . '.candidate';
		PrivateFile::replace($candidate, $yaml);
		try {
			if (!is_executable(self::BINARY)) throw new RuntimeException('AdGuard Home is not installed.');
			$check = CommandOutput::read([self::BINARY, '--no-check-update', '--check-config', '-c', $candidate, '-w', self::DB], 4096, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
			if ($check->exitCode !== 0) {
				throw new RuntimeException('AdGuard Home rejected the configuration: ' . trim(substr($check->stdout, -300)));
			}
			if (!rename($candidate, self::CONFIG)) throw new RuntimeException('The AdGuard Home configuration could not be replaced.');
		} finally {
			if (is_file($candidate)) @unlink($candidate);
		}
	}

	public function pid(): ?int {
		if (PrivateServiceState::absent(self::STATE)) return null;
		return (new PrivateServiceState(self::STATE))->exclusive(fn(): ?int => $this->daemon(new PrivateServiceState(self::STATE))->pid());
	}

	public function stop(): void {
		if (PrivateServiceState::absent(self::STATE)) return;
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(fn() => $this->daemon($state)->stop(10));
	}

	/** Start AdGuard Home, or restart it with the installed configuration. It must answer on its loopback API before the call returns. */
	public function restart(int $httpPort): void {
		self::directories();
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(function () use ($state, $httpPort): void {
			$daemon = $this->daemon($state);
			$daemon->stop(10);
			$daemon->start(static function () use ($httpPort): bool {
				$socket = @fsockopen('127.0.0.1', $httpPort, $code, $message, 0.5);
				if ($socket === false) return false;
				fclose($socket);
				return true;
			});
		});
	}

	public function pausedUntil(): int {
		$bytes = PrivateFile::read(self::PAUSE, 256);
		$row = $bytes === null ? null : json_decode($bytes, true);
		$until = is_array($row) ? ($row['until'] ?? 0) : 0;
		return is_int($until) && ($until === -1 || $until > time()) ? $until : 0;
	}

	public function setPause(int $until): void {
		self::directories();
		if ($until === 0) {
			if (is_file(self::PAUSE)) @unlink(self::PAUSE);
			return;
		}
		PrivateFile::replace(self::PAUSE, json_encode(['until' => $until], JSON_THROW_ON_ERROR));
	}
}
