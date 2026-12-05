<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use Closure;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/** Download the enabled DNS lists to the local files AdGuard Home reads. A failed download keeps the previous copy. */
final readonly class FeedUpdater {
	public const int MAX_BYTES = 33554432;
	private Closure $fetch;

	/** @param ?Closure(string $url):string $fetch returns the list text or throws RuntimeException */
	public function __construct(private string $directory, private string $statusFile, ?Closure $fetch = null, private ?Closure $clock = null) {
		$this->fetch = $fetch ?? self::download(...);
	}

	/** An HTTPS download with a size limit and certificate checks. */
	public static function download(string $url): string {
		if (!ShieldConfig::httpsUrl($url)) throw new RuntimeException('The list address is not a valid HTTPS URL.');
		$context = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 30.0, 'follow_location' => 1, 'max_redirects' => 3, 'ignore_errors' => true,
			'header' => "User-Agent: FreeSense-ThreatShield\r\nAccept: text/plain\r\n"], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
		$body = @file_get_contents($url, false, $context, 0, self::MAX_BYTES + 1);
		$status = 0;
		foreach ($http_response_header ?? [] as $line) {
			if (preg_match('#\AHTTP/\S+\s+(\d{3})#', $line, $m) === 1) $status = (int)$m[1];
		}
		if ($body === false || $status < 200 || $status > 299) throw new RuntimeException('The download failed' . ($status > 0 ? " (HTTP $status)" : '') . '.');
		if (strlen($body) > self::MAX_BYTES) throw new RuntimeException('The list is larger than 32 MB.');
		return $body;
	}

	private function now(): int {
		return $this->clock === null ? time() : ($this->clock)();
	}

	/** Number of rule lines: neither blank nor a comment. */
	public static function rules(string $text): int {
		$count = 0;
		foreach (explode("\n", $text) as $line) {
			$line = trim($line);
			if ($line !== '' && $line[0] !== '!' && $line[0] !== '#') ++$count;
		}
		return $count;
	}

	/** @return array<string,array{ok:bool,time:int,rules:int,error:string}> list id => last result */
	public function status(): array {
		$bytes = PrivateFile::read($this->statusFile, 1048576);
		$rows = $bytes === null ? [] : json_decode($bytes, true);
		return is_array($rows) ? $rows : [];
	}

	/** The newest successful download of any list (a failed run keeps the time of the last good copy), or 0. */
	public function lastUpdate(): int {
		return max([0, ...array_map(static fn(array $row): int => (int)($row['time'] ?? 0), $this->status())]);
	}

	/** Make sure every enabled list has a file, empty until it is downloaded. */
	public function placeholders(array $feeds): void {
		foreach ($feeds as $feed) {
			$file = AdGuardYaml::feedFile($this->directory, $feed['url']);
			if (!is_file($file)) PrivateFile::replace($file, "! not downloaded yet\n");
		}
	}

	/** @param list<array> $feeds list records @return array<string,array> the status after the run */
	public function update(array $feeds): array {
		$status = $this->status();
		$wanted = [];
		foreach ($feeds as $feed) {
			$wanted[$feed['id']] = true;
			if (!$feed['enabled']) continue;
			$file = AdGuardYaml::feedFile($this->directory, $feed['url']);
			try {
				$text = ($this->fetch)($feed['url']);
				if (preg_match('/<\s*(?:html|!doctype)/i', substr($text, 0, 512)) === 1) throw new RuntimeException('The address returned a web page, not a list.');
				$rules = self::rules($text);
				if ($rules === 0) throw new RuntimeException('The list has no rules.');
				PrivateFile::replace($file, str_ends_with($text, "\n") ? $text : $text . "\n");
				$status[$feed['id']] = ['ok' => true, 'time' => $this->now(), 'rules' => $rules, 'error' => ''];
			} catch (RuntimeException $failure) {
				$previous = $status[$feed['id']] ?? [];
				$status[$feed['id']] = ['ok' => false, 'time' => (int)($previous['time'] ?? 0), 'rules' => (int)($previous['rules'] ?? 0),
					'error' => substr($failure->getMessage(), 0, 160)];
			}
		}
		$status = array_intersect_key($status, $wanted);
		PrivateFile::replace($this->statusFile, json_encode($status, JSON_THROW_ON_ERROR));
		return $status;
	}

	/** Remove the files of lists that are no longer configured. */
	public function prune(array $feeds): void {
		$keep = array_map(static fn(array $feed): string => basename(AdGuardYaml::feedFile('', $feed['url'])), $feeds);
		foreach (glob($this->directory . '/feed_*.txt') ?: [] as $file) {
			if (!in_array(basename($file), $keep, true)) @unlink($file);
		}
	}
}
