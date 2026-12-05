<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Downloads the enabled rule sources and installs their category files into the rules directory. HTTPS only, size capped, the MD5 file
 * of a source is checked when it has one, archives are listed before they are extracted and only regular `.rules` files and the two
 * reference files are taken from them. A failed source keeps its old files. Messages never contain a URL (Snort URLs carry the code).
 */
final class Updater {
	public const int MAX_ARCHIVE = 134217728;
	public const int MAX_STATUS = 65536;
	private const array CONFIGS = ['classification.config', 'reference.config'];

	/**
	 * @param ?Closure(string,int):string $fetch the body of an HTTPS URL, at most N bytes (a test supplies its own)
	 * @param ?Closure(string,string):void $extract unpack an archive file into a directory
	 * @param ?Closure():int $now the clock
	 */
	public function __construct(private string $rulesDir, private string $statusFile, private ?Closure $fetch = null, private ?Closure $extract = null, private ?Closure $now = null) {}

	private function time(): int {
		return ($this->now ?? static fn(): int => time())();
	}

	/** The saved state of every source. @return array<string,array{md5:string,updated:int,checked:int,ok:bool,error:string,files:int}> */
	public function status(): array {
		$bytes = PrivateFile::read($this->statusFile, self::MAX_STATUS);
		$saved = $bytes === null ? null : json_decode($bytes, true);
		return is_array($saved) && is_array($saved['sources'] ?? null) ? $saved['sources'] : [];
	}

	public function lastRun(): int {
		$bytes = PrivateFile::read($this->statusFile, self::MAX_STATUS);
		$saved = $bytes === null ? null : json_decode($bytes, true);
		return is_array($saved) && is_int($saved['last'] ?? null) ? $saved['last'] : 0;
	}

	/**
	 * Update the sources. @param list<array> $sources Sources::enabled()
	 * @return list<array{id:string,label:string,state:string,message:string,files:int}>
	 */
	public function run(array $sources, bool $force = false): array {
		$this->ensure($this->rulesDir);
		$status = $this->status();
		$results = [];
		foreach ($sources as $source) {
			try {
				$results[] = $this->one($source, $force, $status);
			} catch (RuntimeException $failure) {
				$old = $status[$source['id']] ?? ['md5' => '', 'updated' => 0, 'files' => 0];
				$status[$source['id']] = ['md5' => $old['md5'], 'updated' => $old['updated'], 'checked' => $this->time(), 'ok' => false, 'error' => $failure->getMessage(), 'files' => $old['files']];
				$results[] = ['id' => $source['id'], 'label' => $source['label'], 'state' => 'failed', 'message' => $failure->getMessage(), 'files' => 0];
			}
		}
		$known = array_column($sources, 'id');
		$status = array_intersect_key($status, array_flip($known));
		PrivateFile::replace($this->statusFile, json_encode(['last' => $this->time(), 'sources' => $status], JSON_THROW_ON_ERROR));
		return $results;
	}

	private function one(array $source, bool $force, array &$status): array {
		$id = $source['id'];
		$old = $status[$id] ?? ['md5' => '', 'updated' => 0, 'files' => 0];
		$remote = '';
		if ($source['md5'] !== null) {
			$remote = self::hash($this->get($source['md5'], 4096));
			if (!$force && $remote === $old['md5'] && $old['files'] > 0) {
				$status[$id] = ['md5' => $remote, 'updated' => $old['updated'], 'checked' => $this->time(), 'ok' => true, 'error' => '', 'files' => $old['files']];
				return ['id' => $id, 'label' => $source['label'], 'state' => 'unchanged', 'message' => 'Already up to date.', 'files' => $old['files']];
			}
		}
		$body = $this->get($source['url'], self::MAX_ARCHIVE);
		$sum = md5($body);
		if ($remote !== '' && !hash_equals($remote, $sum)) throw new RuntimeException('The download does not match its checksum.');
		if ($remote === '' && !$force && $sum === $old['md5'] && $old['files'] > 0) {
			$status[$id] = ['md5' => $sum, 'updated' => $old['updated'], 'checked' => $this->time(), 'ok' => true, 'error' => '', 'files' => $old['files']];
			return ['id' => $id, 'label' => $source['label'], 'state' => 'unchanged', 'message' => 'Already up to date.', 'files' => $old['files']];
		}
		$files = $source['kind'] === 'rules' ? $this->install(['single.rules' => $body], $source) : $this->install($this->unpack($body), $source);
		$status[$id] = ['md5' => $sum, 'updated' => $this->time(), 'checked' => $this->time(), 'ok' => true, 'error' => '', 'files' => $files];
		return ['id' => $id, 'label' => $source['label'], 'state' => 'updated', 'message' => 'Installed.', 'files' => $files];
	}

	/** The 32 hex digits an MD5 file starts with, or ''. */
	public static function hash(string $text): string {
		return preg_match('/\A\s*([0-9a-fA-F]{32})\b/', $text, $m) === 1 ? strtolower($m[1]) : '';
	}

	private function get(string $url, int $max): string {
		if (!Text::httpsUrl($url)) throw new RuntimeException('The download address is not an HTTPS URL.');
		try {
			$body = ($this->fetch ?? self::download(...))($url, $max);
		} catch (RuntimeException) {
			throw new RuntimeException('The download failed.');
		}
		if (strlen($body) > $max) throw new RuntimeException('The download is larger than the limit.');
		return $body;
	}

	/** The default HTTPS download: redirects only to HTTPS, 60 seconds, certificates verified. */
	public static function download(string $url, int $max): string {
		$context = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 60, 'follow_location' => 1, 'max_redirects' => 3, 'user_agent' => 'FreeSense-Suricata',
			'ignore_errors' => false], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
		$stream = @fopen($url, 'rb', false, $context);
		if ($stream === false) throw new RuntimeException('The download failed.');
		try {
			foreach (http_get_last_response_headers() ?? [] as $header) {
				if (stripos($header, 'Location:') === 0 && !str_starts_with(strtolower(trim(substr($header, 9))), 'https://')) throw new RuntimeException('The download was redirected away from HTTPS.');
			}
			$body = stream_get_contents($stream, $max + 1);
		} finally {
			fclose($stream);
		}
		if ($body === false) throw new RuntimeException('The download failed.');
		return $body;
	}

	/** Unpack an archive and return its rule files and reference files, name => bytes. @return array<string,string> */
	private function unpack(string $body): array {
		$work = $this->rulesDir . '/.work-' . bin2hex(random_bytes(6));
		if (!mkdir($work, 0700)) throw new RuntimeException('The rules directory is not writable.');
		try {
			$archive = $work . '/archive.tar.gz';
			file_put_contents($archive, $body);
			$out = $work . '/out';
			mkdir($out, 0700);
			if ($this->extract !== null) {
				($this->extract)($archive, $out);
			} else {
				self::tar($archive, $out);
			}
			$files = [];
			$iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($out, \FilesystemIterator::SKIP_DOTS));
			foreach ($iterator as $file) {
				$name = $file->getFilename();
				if ($file->isLink() || !$file->isFile() || $file->getSize() > 67108864 || !(str_ends_with($name, '.rules') || in_array($name, self::CONFIGS, true)) || !Text::fileName($name)) continue;
				$files[$name] = (string)file_get_contents($file->getPathname());
				if (count($files) > 512) throw new RuntimeException('The archive holds too many files.');
			}
			if ($files === []) throw new RuntimeException('The archive holds no rule files.');
			return $files;
		} finally {
			self::remove($work);
		}
	}

	/** List the archive first (no absolute paths, no `..`), then extract it without owners or permissions. */
	private static function tar(string $archive, string $out): void {
		$list = CommandOutput::read(['/usr/bin/tar', '-tzf', $archive], 4194304);
		if ($list->exitCode !== 0) throw new RuntimeException('The archive cannot be read.');
		foreach (explode("\n", trim($list->stdout)) as $entry) {
			if ($entry === '' || str_starts_with($entry, '/') || str_contains($entry, '..') || preg_match('/[\x00-\x1f]/', $entry) === 1) throw new RuntimeException('The archive holds an unsafe path.');
		}
		if (CommandOutput::read(['/usr/bin/tar', '-xzf', $archive, '-C', $out, '--no-same-owner', '--no-same-permissions'], 4096)->exitCode !== 0) {
			throw new RuntimeException('The archive cannot be unpacked.');
		}
	}

	/**
	 * Write the files of one source and drop that source's files that are gone from the archive.
	 * @param array<string,string> $files
	 */
	private function install(array $files, array $source): int {
		$prefix = $source['prefix'];
		$written = [];
		foreach ($files as $name => $bytes) {
			if (in_array($name, self::CONFIGS, true)) {
				if (trim($bytes) !== '') PrivateFile::replace($this->rulesDir . '/' . $name, $bytes);
				continue;
			}
			$target = $source['kind'] === 'rules' ? rtrim($prefix, '-') . '.rules' : $prefix . $name;
			if (!Text::fileName($target)) throw new RuntimeException('The archive holds an unusable file name.');
			PrivateFile::replace($this->rulesDir . '/' . $target, $bytes);
			$written[$target] = true;
		}
		if ($prefix !== '' && $source['kind'] !== 'rules') {
			foreach (glob($this->rulesDir . '/' . $prefix . '*.rules') ?: [] as $old) {
				if (!isset($written[basename($old)])) @unlink($old);
			}
		}
		return count($written);
	}

	private function ensure(string $dir): void {
		if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) throw new RuntimeException('The rules directory cannot be created.');
	}

	private static function remove(string $dir): void {
		if (!is_dir($dir)) return;
		foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
			$file->isDir() && !$file->isLink() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
		}
		@rmdir($dir);
	}

	/** The category files on disk: name => rule count, plus the engine's own event rules when present. @return array<string,int> */
	public function categories(): array {
		$found = [];
		foreach (glob($this->rulesDir . '/*.rules') ?: [] as $file) {
			$name = basename($file);
			if ($name === 'suricata.rules' || $name === 'flowbit-required.rules') continue;
			$found[$name] = 0;
		}
		ksort($found, SORT_NATURAL | SORT_FLAG_CASE);
		return $found;
	}

	public function path(string $category): ?string {
		$file = $this->rulesDir . '/' . $category;
		return Text::fileName($category) && is_file($file) && !is_link($file) ? $file : null;
	}
}
