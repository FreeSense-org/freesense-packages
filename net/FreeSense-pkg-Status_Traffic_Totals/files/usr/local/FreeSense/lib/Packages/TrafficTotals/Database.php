<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\TrafficTotals;

use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use RuntimeException;

final readonly class Database {
	public const string ROOT = '/var/db/freesense-traffic-totals';
	public const string QUERY = '/usr/local/bin/vnstat';
	public const string DAEMON = '/usr/local/sbin/vnstatd';
	public string $slot;
	public string $config;

	public function __construct(private string $generation) {
		if (!preg_match('/\A[0-9a-f]{32}\z/', $generation)) {
			throw new RuntimeException('Invalid Traffic Totals database selection.');
		}
		$this->slot = self::ROOT . '/generation-' . $generation;
		$this->config = $this->slot . '/vnstat.conf';
	}

	/** Keep SQLite and all native database tooling at the port's service identity. */
	public function run(string $program, array $args, int $limit = 8192): string {
		$result = CommandOutput::read(['/usr/bin/timeout', '5', '/usr/sbin/chroot', '-u', 'vnstat', '-g', 'vnstat', '-G', 'vnstat',
			'/', $program, '--config', $this->config, ...$args], $limit);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The vnStat database operation failed.');
		}
		return $result->stdout;
	}

	private function rootDirectory(string $path): void {
		if (!is_dir($path) && !mkdir($path, 0755)) {
			throw new RuntimeException('Cannot create the Traffic Totals history directory.');
		}
		clearstatcache(true, $path);
		if (realpath($path) !== $path || fileowner($path) !== 0 || (fileperms($path) & 0022)) {
			throw new RuntimeException('Traffic Totals requires a root-controlled history directory.');
		}
		if (!chmod($path, 0755)) {
			throw new RuntimeException('Cannot set the history directory permissions.');
		}
	}

	private function configuration(int $startDay): string {
		if ($startDay < 1 || $startDay > 28) {
			throw new RuntimeException('Invalid billing start day.');
		}
		return "DatabaseDir \"{$this->slot}/data\"\nMonthRotate $startDay\nInterfaceMatchMethod 0\nAlwaysAddNewInterfaces 0\n"
			. "UpdateInterval 5\nPollInterval 5\nSaveInterval 5\nUseLogging 0\n";
	}

	public function billingDay(): int {
		if (!is_file($this->config) || realpath($this->config) !== $this->config || fileowner($this->config) !== 0 || (fileperms($this->config) & 0022)) {
			throw new RuntimeException('Cannot verify the active vnStat configuration.');
		}
		$text = file_get_contents($this->config, length: 1025);
		if (!is_string($text) || !preg_match('/^MonthRotate ([1-9]|1[0-9]|2[0-8])$/m', $text, $match)
			|| $text !== $this->configuration((int)$match[1])) {
			throw new RuntimeException('Unexpected active vnStat configuration.');
		}
		return (int)$match[1];
	}

	public function prepare(int $startDay, array $devices): void {
		$text = $this->configuration($startDay);
		$this->rootDirectory(self::ROOT);
		$this->rootDirectory($this->slot);
		$data = $this->slot . '/data';
		if (!is_dir($data) && (!mkdir($data, 0700) || !chown($data, 'vnstat') || !chgrp($data, 'vnstat'))) {
			throw new RuntimeException('Cannot create a private vnStat data directory.');
		}
		$id = CommandOutput::read(['/usr/bin/id', '-u', 'vnstat'], 16);
		clearstatcache(true, $data);
		if (realpath($data) !== $data || $id->exitCode !== 0 || trim($id->stdout) !== (string)fileowner($data) || (fileperms($data) & 0777) !== 0700) {
			throw new RuntimeException('The vnStat database directory has an unexpected owner or mode.');
		}
		PrivateFile::replace($this->config, $text);
		if (!chmod($this->config, 0644)) {
			throw new RuntimeException('Could not make the vnStat configuration readable.');
		}
		if (!is_file($data . '/vnstat.db')) {
			$this->run(self::DAEMON, ['--noadd', '--initdb']);
		}
		$content = trim($this->run(self::QUERY, ['--dbiflist', '1'], 16384));
		$known = $content === '' ? [] : explode("\n", $content);
		foreach ($known as $name) {
			if (InterfaceBinding::validDevice($name) && !in_array($name, $devices, true)) {
				$this->run(self::QUERY, ['-i', $name, '--rename', 'retired-' . $name, '--force']);
			}
		}
		foreach ($devices as $device) {
			if (!InterfaceBinding::validDevice($device)) {
				throw new RuntimeException('Invalid assigned device for Traffic Totals.');
			}
			if (in_array('retired-' . $device, $known, true)) {
				$this->run(self::QUERY, ['-i', 'retired-' . $device, '--rename', $device, '--force']);
			} elseif (!in_array($device, $known, true)) {
				$this->run(self::QUERY, ['-i', $device, '--add', '--force']);
			}
		}
	}

	public function matches(int $startDay): bool {
		try {
			return $this->billingDay() === $startDay;
		} catch (RuntimeException) {
			return false;
		}
	}

	/** Keep the previous history recoverable until another reset selects a third generation. */
	public function confirm(): void {
		$marker = self::ROOT . '/history.json';
		$before = is_file($marker) ? json_decode(file_get_contents($marker, length: 257), true) : [];
		if (!is_array($before) || !array_is_list($before) || count($before) > 2) {
			throw new RuntimeException('Invalid Traffic Totals history index.');
		}
		foreach ($before as $generation) {
			if (!is_string($generation) || !preg_match('/\A[0-9a-f]{32}\z/', $generation)) {
				throw new RuntimeException('Invalid prior Traffic Totals history.');
			}
		}
		$keep = array_slice(array_values(array_unique([$this->generation, ...$before])), 0, 2);
		if ($keep !== $before) {
			PrivateFile::replace($marker, json_encode($keep, JSON_THROW_ON_ERROR));
		}
		foreach (glob(self::ROOT . '/generation-*', GLOB_ONLYDIR) ?: [] as $old) {
			if (in_array(substr(basename($old), strlen('generation-')), $keep, true)
				|| !preg_match('/\Ageneration-[0-9a-f]{32}\z/', basename($old)) || realpath($old) !== $old || fileowner($old) !== 0) {
				continue;
			}
			$data = $old . '/data';
			if (is_dir($data) && realpath($data) === $data) {
				// Root unlinks only known directory entries. It never follows the collector's links.
				foreach (['vnstat.db', 'vnstat.db-shm', 'vnstat.db-wal', 'vnstat.db-journal'] as $name) {
					if (file_exists("$data/$name") || is_link("$data/$name")) {
						if (!unlink("$data/$name")) {
							throw new RuntimeException('Could not retire the reset database.');
						}
					}
				}
				if (!rmdir($data)) {
					throw new RuntimeException('The retired vnStat directory contains unrecognized files.');
				}
			}
			if (is_file($old . '/vnstat.conf') && !unlink($old . '/vnstat.conf')) {
				throw new RuntimeException('Could not retire the previous collector configuration.');
			}
			if (!rmdir($old)) {
				throw new RuntimeException('Could not remove the retired vnStat generation.');
			}
		}
	}
}
