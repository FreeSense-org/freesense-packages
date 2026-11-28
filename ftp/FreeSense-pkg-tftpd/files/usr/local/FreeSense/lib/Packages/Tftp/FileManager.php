<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use DOMDocument;

use Closure;
use DomainException;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\{PackageFileReader, PackageArchiveReader};
use FreeSense\System\CommandOutput;
use FreeSense\Http\UploadedFile;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/* The package owns the file operation. The System owns routing, grants and the form. */
final readonly class FileManager implements PackageFileReader, PackageArchiveReader {
	public const int MAX_FILES = 4096;
	private UploadBatch $batch;
	private FileBackup $backup;

	public function __construct(private string $root = '/tftpboot', Closure $move = rename(...), string $backupDirectory = '/var/db/freesense-tftp-backup') {
		$this->backup = new FileBackup($backupDirectory);
		$this->batch = new UploadBatch($root, $move);
	}

	public function values(): array {
		return $this->locked(fn(): array => $this->view($this->entries()));
	}

	public function download(string $filename): ?FileAttachment {
		if (!UploadedFile::validFilename($filename)) return null;
		return $this->locked(function () use ($filename): ?FileAttachment {
			$nobody = null;
			return $this->openDownload($filename, self::identity($this->root . '/' . $filename), $nobody);
		});
	}

	public function archive(): FileAttachment {
		return $this->locked(function (): FileAttachment {
			$entries = $this->entries();
			if (array_sum(array_column($entries, 2)) > FileBackup::MAX_BYTES) {
				throw new FormError(413, 'archive_too_large', 'A TFTP archive supports up to 256 MiB of file contents.');
			}
			return PortableArchive::create(function (Closure $append) use ($entries): void {
				$nobody = null;
				foreach ($entries as $name => $identity) {
					$name = (string)$name;
					$file = $this->openDownload($name, $identity, $nobody);
					if ($file === null) throw new FormError(409, 'archive_incomplete', 'A listed TFTP file is unavailable for export.');
					$append($file, $identity[4]);
					if (self::identity($this->root . '/' . $name) !== $identity) {
						throw new FormError(409, 'archive_changed', 'A TFTP file changed during export. Retry the download.');
					}
				}
			});
		});
	}

	private function openDownload(string $filename, ?array $identity, ?int &$nobody): ?FileAttachment {
		$path = $this->root . '/' . $filename;
		if ($identity === null) return null;
		$stream = @fopen($path, 'rb');
		if ($stream === false) return null;
		try {
			$stat = fstat($stream);
			if (!$stat || [$stat['dev'], $stat['ino'], $stat['size'], $stat['ctime'], $stat['mtime']] !== $identity
				|| self::identity($path) !== $identity || $stat['nlink'] !== 1 || ($stat['mode'] & 0177022) !== 0100000
				|| !self::downloadOwner($stat, $nobody)) {
				return null;
			}
			if ($stat['size'] > FileAttachment::MAX_BYTES) {
				throw new FormError(413, 'file_too_large', 'The file exceeds the download limit.');
			}
			$file = new FileAttachment($filename, $stat['size'], $stream);
			$stream = null; // The response now owns the open descriptor.
			return $file;
		} finally {
			if (is_resource($stream)) fclose($stream);
		}
	}

	private static function downloadOwner(array $stat, ?int &$nobody): bool {
		// Admit public root-provisioned boot files and the package's nobody-owned uploads.
		if ($stat['uid'] === 0) return ($stat['mode'] & 0004) !== 0;
		if ($nobody === null) {
			$account = CommandOutput::read(['/usr/bin/id', '-u', 'nobody'], 32);
			$uid = trim($account->stdout);
			$nobody = $account->exitCode === 0 && preg_match('/^[1-9][0-9]*$/D', $uid) ? (int)$uid : -1;
		}
		return $stat['uid'] === $nobody && ($stat['mode'] & 0400) !== 0;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'] ?? null;
		if (count($fields) !== (in_array($operation, ['backup', 'restore'], true) ? 1 : 2) || !is_string($revision) || !preg_match('/\A[0-9a-f]{64}\z/', $revision)) {
			throw new InvalidArgumentException('Supply the current TFTP file list revision.');
		}
		return $this->locked(function () use ($operation, $fields, $revision): array {
			$entries = $this->entries();
			$current=$this->view($entries);
			if (!hash_equals($current['revision'], $revision)) {
				throw new DomainException('The TFTP file list changed. Refresh before continuing.');
			}
			if ($current['backupUnavailable'] && in_array($operation,['backup','restore'],true)) {
				throw new DomainException('The local backup needs operator attention. Check its storage and permissions.');
			}
			if ($operation === 'backup') {
				$this->backup->create($this->root,$entries);
			} elseif ($operation === 'restore') {
				$this->backup->restore(fn(array $files) => $this->batch->restoreFiles($files,$entries));
			} elseif ($operation === 'upload') {
				$this->batch->publish($fields['file'] ?? null, $entries);
			} elseif ($operation === 'remove') {
				$name = $fields['filename'] ?? null;
				if (!is_string($name) || !UploadedFile::validFilename($name) || !isset($entries[$name])) {
					throw new InvalidField('filename', 'Select a current TFTP file.');
				}
				$file = "$this->root/$name";
				if (self::identity($file) !== $entries[$name]) {
					throw new DomainException('The selected TFTP file changed.');
				}
				if (!@unlink($file)) {
					throw new RuntimeException('The TFTP file could not be removed.');
				}
			} else {
				throw new InvalidArgumentException('Unknown TFTP file operation.');
			}
			return $this->view($this->entries());
		});
	}

	private function locked(Closure $operation): mixed {
		clearstatcache(true);
		if (realpath($this->root) !== $this->root) {
			throw new RuntimeException('The TFTP file directory is unavailable.');
		}
		$directory = @fopen($this->root, 'rb');
		if ($directory === false) {
			throw new RuntimeException('The TFTP file directory is unavailable.');
		}
		try {
			$opened = fstat($directory);
			if (!$opened || ($opened['mode'] & 0170022) !== 0040000
				|| ($this->root === '/tftpboot' && $opened['uid'] !== 0)
				|| !flock($directory, LOCK_EX)) {
				throw new RuntimeException('The TFTP file directory must have a trusted owner and permissions.');
			}
			clearstatcache(true);
			$actual = @lstat($this->root);
			if (!$actual || $actual['dev'] !== $opened['dev'] || $actual['ino'] !== $opened['ino']) {
				throw new RuntimeException('The TFTP directory changed. Refresh before continuing.');
			}
			$this->batch->recover();
			return $operation();
		} finally {
			fclose($directory);
		}
	}

	public static function identity(string $file): ?array {
		clearstatcache(true, $file);
		$stat = @lstat($file);
		if (!$stat || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1) {
			return null;
		}
		return [$stat['dev'], $stat['ino'], $stat['size'], $stat['ctime'], $stat['mtime']];
	}

	private function entries(): array {
		$entries = [];
		$count = 0;
		$directory = @opendir($this->root);
		if ($directory === false) {
			throw new RuntimeException('The TFTP file directory could not be listed.');
		}
		try {
			while (($name = readdir($directory)) !== false) {
				if ($name === '.' || $name === '..') {
					continue;
				}
				if (++$count > self::MAX_FILES) {
					throw new RuntimeException('The TFTP directory exceeds the file-management limit.');
				}
				if (UploadedFile::validFilename($name) && ($id = self::identity("$this->root/$name")) !== null) {
					$entries[$name] = $id;
				}
			}
		} finally {
			closedir($directory);
		}
		ksort($entries, SORT_STRING);
		return $entries;
	}

	private function view(array $entries): array {
		$unavailable=false;
		try {
			$backup=$this->backup->summary();
		} catch (\Exception) {
			// A damaged backup must not block normal file listings, uploads or removals.
			$backup=null;
			$unavailable=true;
		}
		$revision=hash('sha256', json_encode($entries, JSON_THROW_ON_ERROR));
		if ($unavailable) $revision=hash('sha256',$revision . 'backup_unavailable');
		if ($backup!==null) {
			$revision=hash('sha256',$revision . $backup['revision']);
			unset($backup['revision']);
		}
		return ['revision' => $revision, 'backup' => $backup, 'backupUnavailable' => $unavailable,
			'files' => array_map(strval(...), array_keys($entries)), 'filename' => ''];
	}
}
