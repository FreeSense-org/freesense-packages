<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use RuntimeException;

/** Read the exact regular file attested by the active service. */
final class LogSnapshot {
	private static function requireFile(array|false $observed, array $approved): void {
		if ($observed === false || ($observed['mode'] & 0170000) !== 0100000 || $observed['nlink'] !== 1
			|| $observed['dev'] !== $approved['device'] || $observed['ino'] !== $approved['inode']
			|| $observed['uid'] !== $approved['uid'] || $observed['gid'] !== $approved['gid']
			|| ($observed['mode'] & 07777) !== $approved['mode']) {
			throw new RuntimeException('The approved log file is unavailable. Refresh to try again.');
		}
	}

	public static function bytes(array $approved): array {
		$path = $approved['path'];
		clearstatcache(true, $path);
		self::requireFile(@lstat($path), $approved);
		if (realpath($path) !== $path) throw new RuntimeException('The approved log path has changed.');
		$file = @fopen($path, 'rb');
		if ($file === false) throw new RuntimeException('The approved log could not be opened.');
		try {
			$before = fstat($file);
			self::requireFile($before, $approved);
			$length = min($before['size'], LogRows::MAX_INPUT);
			$start = $before['size'] - $length;
			if (fseek($file, $start) !== 0 || ($suffix = stream_get_contents($file, $length)) === false || strlen($suffix) !== $length) {
				throw new RuntimeException('The approved log changed during the read.');
			}
			clearstatcache(true, $path);
			$after = @lstat($path);
			self::requireFile($after, $approved);
			if (realpath($path) !== $path || $after['size'] < $before['size'] || ($after['size'] === $before['size']
				&& ($after['ctime'] !== $before['ctime'] || $after['mtime'] !== $before['mtime']))) {
				throw new RuntimeException('The approved log rotated or changed during the read.');
			}
			return [$suffix, $start === 0];
		} finally {
			fclose($file);
		}
	}

	public static function read(array $approved, string $filter, bool $inverse, int $limit): array {
		[$raw, $atBoundary] = self::bytes($approved);
		return LogRows::select($raw, $atBoundary, $filter, $inverse, $limit);
	}
}
