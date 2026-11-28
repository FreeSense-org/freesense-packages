<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use Closure;
use DomainException;
use FilesystemIterator;
use FreeSense\Http\UploadedFile;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/* The caller holds the root directory lock throughout recovery, staging and publication. */
final readonly class UploadBatch {
	private string $journal;

	public function __construct(private string $root, private Closure $move) {
		$this->journal = "$root/.freesense-uploads";
	}

	public function publish(mixed $files, array $before): void {
		if (!is_array($files) || !array_is_list($files) || count($files) < 1 || count($files) > 8) {
			throw new InvalidArgumentException('Select between one and eight TFTP files.');
		}
		$this->publishFiles($files,$before,67108864);
	}

	/** The archive reader has already bounded the member count and verified its manifest. */
	public function restoreFiles(array $files,array $before): void {
		if (!array_is_list($files) || count($files)<1 || count($files)>FileManager::MAX_FILES) throw new InvalidArgumentException('Invalid TFTP backup member count.');
		$this->publishFiles($files,$before,FileBackup::MAX_BYTES);
	}

	private function publishFiles(array $files,array $before,int $limit): void {
		$total = 0;
		$new = 0;
		$names = [];
		foreach ($files as $item) {
			if (!$item instanceof UploadedFile || !UploadedFile::validFilename($item->filename) || isset($names[$item->filename])
				|| $item->size < 0 || $item->size > 67108864 || ($total += $item->size) > $limit) {
				throw new InvalidArgumentException('Use distinct valid TFTP filenames and keep within the transfer limits.');
			}
			$names[$item->filename] = true;
			$id = $before[$item->filename] ?? null;
			$this->beforePublish($this->root . '/' . $item->filename, $id);
			$new += (int)($id === null);
		}
		if (iterator_count(new FilesystemIterator($this->root)) + $new > FileManager::MAX_FILES) {
			throw new InvalidField('file', 'The upload would exceed the TFTP directory limit.');
		}
		if (!mkdir($this->journal, 0700)) {
			throw new RuntimeException('Could not stage the TFTP upload.');
		}
		try {
			$plan = [];
			foreach ($files as $i => $item) {
				$stage = "$this->journal/new.$i";
				$this->stage($stage, $item);
				$plan[] = ['name' => $item->filename, 'old' => $before[$item->filename] ?? null,
					'new' => FileManager::identity($stage) ?? throw new RuntimeException('The staged file changed.')];
			}
			$encoded = json_encode($plan, JSON_THROW_ON_ERROR);
			$tmp = "$this->journal/plan.tmp";
			if (file_put_contents($tmp, $encoded) !== strlen($encoded)) {
				throw new RuntimeException('Could not record the TFTP upload plan.');
			}
			$this->sync($tmp);
			$this->rename($tmp, "$this->journal/plan.json");
			$this->sync($this->journal);
			$this->sync($this->root);
			foreach ($plan as $i => $entry) {
				$target = $this->root . '/' . $entry['name'];
				$this->beforePublish($target, $entry['old']);
				if ($entry['old'] !== null) {
					$this->rename($target, "$this->journal/old.$i");
				}
				$this->rename("$this->journal/new.$i", $target);
			}
			$this->sync($this->root);
			$this->sync($this->journal);
			$this->rename("$this->journal/plan.json", "$this->journal/committed");
			$this->sync($this->journal);
		} catch (Throwable $failure) {
			$this->recover();
			throw $failure;
		}
		$this->recover();
	}

	private function stage(string $path, UploadedFile $item): void {
		// The containing directory is private from its creation, including during streaming.
		$target = fopen($path, 'xb');
		if ($target === false) {
			throw new RuntimeException('Could not stage the TFTP upload.');
		}
		try {
			$source = $item->open();
			try {
				if (stream_copy_to_stream($source, $target, $item->size + 1) !== $item->size) {
					throw new InvalidArgumentException('The upload byte count differs from its declared size.');
				}
			} finally {
				fclose($source);
			}
			// Debian's portable test container calls FreeBSD's nobody group nogroup.
			if (!chmod($path, 0640) || !chown($path, 'nobody')
				|| (!@chgrp($path, 'nobody') && !(PHP_OS_FAMILY === 'Linux' && @chgrp($path, 'nogroup')))
				|| !fflush($target) || !fsync($target)) {
				throw new RuntimeException('Could not finalize TFTP file permissions and bytes.');
			}
		} finally {
			fclose($target);
		}
	}

	private function beforePublish(string $path, ?array $expected): void {
		$id = FileManager::identity($path);
		if ($id !== $expected || ($expected === null && @lstat($path) !== false)) {
			throw new DomainException('The TFTP destination is unavailable or changed.');
		}
	}

	public function recover(): void {
		clearstatcache(true);
		if (!file_exists($this->journal) && !is_link($this->journal)) {
			return;
		}
		if (realpath($this->journal) !== $this->journal || !is_dir($this->journal)
			|| (fileperms($this->journal) & 0777) !== 0700 || fileowner($this->journal) !== fileowner($this->root)) {
			throw new RuntimeException('Unsafe TFTP transaction directory. Operator recovery required.');
		}
		$pending = "$this->journal/plan.json";
		if (is_file($pending)) {
			$raw = file_get_contents($pending, length: 2097153);
			$plan = is_string($raw) && strlen($raw) <= 2097152 ? json_decode($raw, true) : null;
			if (!is_array($plan) || !array_is_list($plan) || count($plan) < 1 || count($plan) > FileManager::MAX_FILES) {
				throw new RuntimeException('The TFTP recovery journal is invalid.');
			}
			$seen = [];
			foreach ($plan as $entry) {
				if (!is_array($entry) || !is_string($entry['name'] ?? null) || !UploadedFile::validFilename($entry['name'])
					|| isset($seen[$entry['name']]) || !self::validIdentity($entry['new'] ?? null) || !array_key_exists('old', $entry)
					|| ($entry['old'] !== null && !self::validIdentity($entry['old']))) {
					throw new RuntimeException('The TFTP recovery journal is invalid.');
				}
				$seen[$entry['name']] = true;
			}
			foreach (array_reverse($plan, true) as $i => $entry) {
				$this->restore($i, $entry);
			}
			$this->sync($this->root);
			$this->sync($this->journal);
			$this->rename($pending, "$this->journal/recovered");
			$this->sync($this->journal);
		}
		foreach (new FilesystemIterator($this->journal) as $file) {
			if (!$file->isFile() || $file->isLink() ||
				!preg_match('/\A(?:(?:old|new)\.(0|[1-9][0-9]{0,3})|plan\.tmp|committed|recovered)\z/', $file->getFilename(), $match)
				|| (isset($match[1]) && (int)$match[1] >= FileManager::MAX_FILES)) {
				throw new RuntimeException('Unrecognized TFTP transaction file. Operator recovery required.');
			}
			if (!unlink($file->getPathname())) {
				throw new RuntimeException('Could not clean up the TFTP transaction.');
			}
		}
		if (!rmdir($this->journal)) {
			throw new RuntimeException('Could not finish TFTP transaction recovery.');
		}
		$this->sync($this->root);
	}

	private function restore(int $i, array $entry): void {
		$target = $this->root . '/' . $entry['name'];
		$backup = "$this->journal/old.$i";
		$actual = FileManager::identity($target);
		if ($this->sameFile($actual, $entry['new'])) {
			if (!unlink($target)) {
				throw new RuntimeException('Could not revert the published TFTP file.');
			}
			$actual = null;
		}
		if ($this->sameFile($actual, $entry['old'])) {
			return; // Still original, or already restored before an interruption.
		}
		if ($actual !== null || @lstat($target) !== false) {
			throw new RuntimeException('A TFTP recovery destination changed. Operator recovery required.');
		}
		if ($entry['old'] !== null) {
			if (!$this->sameFile(FileManager::identity($backup), $entry['old'])) {
				throw new RuntimeException('The original TFTP file could not be identified.');
			}
			$this->rename($backup, $target);
		}
	}

	private static function validIdentity(mixed $identity): bool {
		return is_array($identity) && array_is_list($identity) && count($identity) === 5
			&& array_all($identity, static fn(mixed $value): bool => is_int($value));
	}

	private function sameFile(?array $current, ?array $saved): bool {
		// rename may change ctime; device, inode, size and modification time identify the saved file.
		return $current !== null && $saved !== null && count($saved) === 5
			&& $current[0] === $saved[0] && $current[1] === $saved[1] && $current[2] === $saved[2] && $current[4] === $saved[4];
	}

	private function rename(string $from, string $to): void {
		if (!($this->move)($from, $to)) {
			throw new RuntimeException('Could not complete the TFTP transaction rename.');
		}
	}

	private function sync(string $path): void {
		$stream = fopen($path, 'rb');
		if ($stream === false) {
			throw new RuntimeException('Could not synchronize TFTP transaction data.');
		}
		try {
			if (!fsync($stream)) {
				throw new RuntimeException('Could not synchronize the TFTP transaction.');
			}
		} finally {
			fclose($stream);
		}
	}
}
