<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;

/** The log management settings applied to the log directory of one instance: size limits, retention and the free-space share. */
final readonly class LogRotation {
	/** Log file => the prefix of its settings. */
	public const array LOGS = ['alerts.log' => 'alert', 'block.log' => 'block', 'eve.json' => 'eve', 'http.log' => 'http', 'tls.log' => 'tls', 'stats.log' => 'stats', 'sid_changes.log' => 'sid_changes'];
	/** Directory => the setting that holds its retention in hours. */
	public const array STORES = ['filestore' => 'file_store_retention', 'pcap' => 'pkt_capture_file_retention', 'certs' => 'tls_certs_store_retention'];

	public function __construct(private ?Closure $now = null, private ?Closure $free = null) {}

	private function time(): int {
		return $this->now === null ? time() : ($this->now)();
	}

	/**
	 * @param array<string,mixed> $g the global settings
	 * @return int the number of files changed
	 */
	public function run(array $g, string $dir): int {
		if (!$g['enable_log_mgmt'] || !is_dir($dir)) return 0;
		$changed = 0;
		foreach (self::LOGS as $file => $prefix) {
			$path = "$dir/$file";
			$limit = (int)$g[$prefix . '_log_limit_size'] * 1048576;
			if ($limit > 0 && is_file($path) && !is_link($path) && filesize($path) > $limit) {
				@unlink("$path.1");
				if (rename($path, "$path.1")) {
					file_put_contents($path, '');
					$changed++;
				}
			}
			$hours = (int)$g[$prefix . '_log_retention'];
			if ($hours > 0 && is_file("$path.1") && filemtime("$path.1") + $hours * 3600 < $this->time()) {
				unlink("$path.1");
				$changed++;
			}
		}
		foreach (self::STORES as $name => $key) {
			$hours = (int)$g[$key];
			if ($hours > 0 && is_dir("$dir/$name") && !is_link("$dir/$name")) $changed += $this->prune("$dir/$name", $this->time() - $hours * 3600);
		}
		if ($g['suricataloglimit']) $changed += $this->shrink($dir, (int)$g['suricataloglimitsize']);
		return $changed;
	}

	private function prune(string $dir, int $before): int {
		$changed = 0;
		foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)) as $file) {
			if ($file->isFile() && !$file->isLink() && $file->getMTime() < $before && @unlink($file->getPathname())) $changed++;
		}
		return $changed;
	}

	/** Remove the rotated copies when the log directory uses more than the given share of its disk. */
	private function shrink(string $dir, int $percent): int {
		$used = 0;
		foreach (glob("$dir/*") ?: [] as $path) if (is_file($path)) $used += (int)filesize($path);
		$free = $this->free === null ? (int)disk_free_space($dir) : ($this->free)($dir);
		if ($used === 0 || $used * 100 <= ($used + $free) * $percent) return 0;
		$changed = 0;
		foreach (glob("$dir/*.1") ?: [] as $path) {
			if (is_file($path) && !is_link($path) && unlink($path)) $changed++;
		}
		return $changed;
	}
}
