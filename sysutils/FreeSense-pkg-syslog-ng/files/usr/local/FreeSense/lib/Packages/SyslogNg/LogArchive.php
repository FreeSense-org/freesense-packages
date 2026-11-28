<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use FreeSense\Firewall\FilterLog\{FilterLogFile, LogCompression};
use InvalidArgumentException;
use RuntimeException;

/** Decode a service-approved archive under the viewer's shared byte and time ceilings. */
final class LogArchive {
	public static function read(array $approved, int $remaining, int $deadline): array {
		if ($remaining < 1 || $remaining > LogRows::MAX_INPUT) {
			throw new InvalidArgumentException('Invalid log archive byte budget.');
		}
		if (hrtime(true) >= $deadline) return ['', false, 'time'];
		$path = $approved['path'];
		clearstatcache(true, $path);
		if ($approved['uid'] !== 0 || $approved['gid'] !== 0 || $approved['mode'] !== 0600 || realpath($path) !== $path) {
			throw new RuntimeException('The approved archive path or ownership has changed.');
		}
		$file = FilterLogFile::open($path, ['dev'=>$approved['device'],'ino'=>$approved['inode']]);
		$codec = match ($approved['codec']) {
			'plain' => LogCompression::Plain,
			'gz' => LogCompression::Gzip,
			'bz2' => LogCompression::Bzip2,
			default => throw new RuntimeException('The approved archive codec is unavailable.'),
		};
		if ($codec === LogCompression::Plain) {
			[$raw, $start] = $file->tail($remaining);
			$reason = null;
		} else {
			[$raw, $reason] = $file->expand($remaining, $deadline, $codec);
			$start = 0;
		}
		$file->verify(false);
		return [$raw, $start === 0, $reason];
	}
}
