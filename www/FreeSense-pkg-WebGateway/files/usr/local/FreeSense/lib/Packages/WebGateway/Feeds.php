<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use Closure;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\System\CommandOutput;

/**
 * The scheduled policy feeds: HTTPS domain or hosts lists are downloaded, normalised, de-duplicated and compiled into one database
 * that the block list reads. A failed download, an oversize feed or too many entries leaves the last-known-good database active.
 */
final readonly class Feeds {
	public const string CURL = '/usr/local/bin/curl';
	private Closure $fetch;

	/** @param ?Closure(string,int):?string $fetch the body of a URL (at most that many bytes), or null when it cannot be had */
	public function __construct(private string $directory, ?Closure $fetch = null) {
		$this->fetch = $fetch ?? self::download(...);
	}

	/** One entry per line: a domain, a leading-dot domain, or a hosts line `0.0.0.0 domain`; comments are ignored. @return list<string> */
	public static function parse(string $body): array {
		$domains = [];
		foreach (preg_split('/\R/', $body) ?: [] as $line) {
			$line = strtolower(trim((string)preg_replace('/\s+#.*\z/', '', $line)));
			$line = (string)preg_replace('/\A0\.0\.0\.0\s+/', '', $line);
			if ($line !== '' && Rules::domain($line) !== null) {
				$domains[$line] = true;
			}
		}
		return array_keys($domains);
	}

	private static function download(string $url, int $maxBytes): ?string {
		$file = tempnam(sys_get_temp_dir(), 'wgfeed');
		if ($file === false) {
			return null;
		}
		try {
			$result = CommandOutput::read([self::CURL, '--fail', '--silent', '--show-error', '--location', '--proto', '=https', '--proto-redir', '=https',
				'--max-time', '120', '--max-filesize', (string)$maxBytes, '--output', $file, $url], 512, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin']);
			$size = @filesize($file);
			return $result->exitCode === 0 && $size !== false && $size <= $maxBytes ? (string)file_get_contents($file) : null;
		} finally {
			@unlink($file);
		}
	}

	private function ensure(): void {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new PackageRefused('Unable to create the feed database directory.');
		}
	}

	private function replace(string $name, string $contents): void {
		$path = $this->directory . '/' . $name;
		$temporary = $path . '.' . bin2hex(random_bytes(4)) . '.tmp';
		if (file_put_contents($temporary, $contents) !== strlen($contents) || !@chmod($temporary, 0600) || !rename($temporary, $path)) {
			@unlink($temporary);
			throw new PackageRefused('Unable to activate the compiled feed database.');
		}
	}

	/** @return list<string> the active compiled domains */
	public function domains(): array {
		$text = @file_get_contents($this->directory . '/active.domains', length: 64 * 1048576);
		return $text === false ? [] : array_values(array_filter(array_map('trim', explode("\n", $text)), static fn(string $line): bool => $line !== ''));
	}

	/** @return array{updated?:int,entries?:int,sources?:int} the last successful compilation */
	public function status(): array {
		$text = @file_get_contents($this->directory . '/status.json', length: 4096);
		$status = $text === false ? null : json_decode($text, true);
		return is_array($status) ? array_intersect_key($status, array_flip(['updated', 'entries', 'sources'])) : [];
	}

	/** Is a scheduled update due? The scheduler runs hourly; the interval is a setting of 1 to 720 hours. */
	public function due(array $settings, ?int $now = null): bool {
		return $settings['feeds_enable'] === 'on' && (($this->status()['updated'] ?? 0) + (int)$settings['feed_interval'] * 3600) <= ($now ?? time());
	}

	/** Download and compile every feed. @return array{updated:int,entries:int,sources:int} */
	public function update(array $settings, ?int $now = null): array {
		if ($settings['feeds_enable'] !== 'on') {
			throw new PackageRefused('Feed updates are disabled.');
		}
		$urls = Rules::lines($settings['feed_urls']);
		if ($urls === []) {
			throw new PackageRefused('No feeds are configured.');
		}
		$this->ensure();
		$limit = (int)$settings['feed_max_mb'] * 1048576;
		$domains = [];
		foreach ($urls as $url) {
			if (!Rules::validFeedUrl($url)) {
				throw new PackageRefused('Feed download failed; the last-known-good database remains active.');
			}
			$body = ($this->fetch)($url, $limit);
			if ($body === null || strlen($body) > $limit) {
				throw new PackageRefused('Feed download failed; the last-known-good database remains active.');
			}
			foreach (self::parse($body) as $domain) {
				$domains[$domain] = true;
			}
			if (count($domains) > (int)$settings['feed_max_entries']) {
				throw new PackageRefused('A feed exceeded the configured entry limit; the last-known-good database remains active.');
			}
		}
		ksort($domains);
		$status = ['updated' => $now ?? time(), 'entries' => count($domains), 'sources' => count($urls)];
		$this->replace('active.domains', $domains === [] ? '' : implode("\n", array_keys($domains)) . "\n");
		$this->replace('status.json', json_encode($status, JSON_THROW_ON_ERROR));
		return $status;
	}
}
