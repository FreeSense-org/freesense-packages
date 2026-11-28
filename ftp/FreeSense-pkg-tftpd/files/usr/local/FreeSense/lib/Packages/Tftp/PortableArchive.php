<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use Closure;
use FreeSense\Http\FileAttachment;
use RuntimeException;

/** Write POSIX ustar entries from held descriptors. Only long basenames require a PAX path record. */
final class PortableArchive {
	public const string NAME = 'tftp.bak.tgz';
	private const int BLOCK = 512;

	public static function create(Closure $members): FileAttachment {
		$output = tmpfile();
		if ($output === false) throw new RuntimeException('Cannot reserve the archive stream.');
		try {
			// Only the private open descriptor survives while the compressor or HTTP client is running.
			if (!unlink(stream_get_meta_data($output)['uri'])) throw new RuntimeException('Cannot protect the archive stream.');
			$process = proc_open(['/usr/bin/gzip', '-1nc'], [0 => ['pipe','r'], 1 => $output, 2 => ['file','/dev/null','w']], $pipes, null, ['LC_ALL' => 'C']);
			if (!is_resource($process)) throw new RuntimeException('Cannot start the archive compressor.');
			$pipe = $pipes[0];
			try {
				self::header($pipe, 'tftpboot/', 0, '5', '', 0);
				$members(static function (FileAttachment $file, int $mtime) use ($pipe): void {
					$name = $file->filename;
					if (strlen($name) > 100) {
						// The record length includes its own decimal digits, space and terminating newline.
						$value = " path=tftpboot/$name\n";
						$length = strlen($value) + 1;
						while ($length !== strlen($value) + strlen((string)$length)) $length = strlen($value) + strlen((string)$length);
						$record = $length . $value;
						self::header($pipe, '.pax-header', strlen($record), 'x', 'tftpboot', $mtime);
						self::write($pipe, str_pad($record, self::BLOCK, "\0"));
						$name = '.pax-member';
					}
					self::header($pipe, $name, $file->size, '0', 'tftpboot', $mtime);
					if ($file->copyTo($pipe) !== $file->size) throw new RuntimeException('A TFTP archive member was truncated.');
					self::write($pipe, str_repeat("\0", (self::BLOCK - $file->size % self::BLOCK) % self::BLOCK));
				});
				self::write($pipe, str_repeat("\0", 2 * self::BLOCK));
			} finally {
				fclose($pipe);
				$code = proc_close($process);
			}
			$size = fstat($output)['size'];
			if ($code !== 0 || $size < 1 || $size > FileAttachment::MAX_ARCHIVE_BYTES || !rewind($output)) {
				throw new RuntimeException('The archive could not be completed within the transfer limit.');
			}
			$file = new FileAttachment(self::NAME, $size, $output, archive: true);
			$output = null;
			return $file;
		} finally {
			if (is_resource($output)) fclose($output);
		}
	}

	private static function header(mixed $pipe, string $name, int $size, string $type, string $prefix, int $mtime): void {
		$header = pack('a100a8a8a8a12a12a8a1a100a6a2a32a32a8a8a155a12', $name,
			$type === '5' ? '0000755' : '0000644', '0000000', '0000000', sprintf('%011o',$size),
			sprintf('%011o', max(0,min($mtime,077777777777))), '        ', $type, '', 'ustar', '00', '', '', '', '', $prefix, '');
		$sum = array_sum(unpack('C*', $header));
		self::write($pipe, substr_replace($header, sprintf("%06o\0 ", $sum), 148, 8));
	}

	private static function write(mixed $pipe, string $bytes): void {
		if (fwrite($pipe, $bytes) !== strlen($bytes)) throw new RuntimeException('Could not write the complete TFTP archive.');
	}
}
