<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Everything the package asks of `cscli`. cscli waits for the local API without a timeout, so every call runs under timeout(1) for ten
 * seconds, and the calls that need the API are not made while CrowdSec is stopped. Output is reduced to the fields the pages show.
 */
final readonly class CrowdSecCli {
	public const string BINARY = '/usr/local/bin/cscli';
	public const array HUB = ['collections', 'parsers', 'scenarios'];
	public const int MAX_ROWS = 5000;
	public const string ITEM = '/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z/D';
	public const string TOKEN = '/\A[A-Za-z0-9][A-Za-z0-9._-]{9,511}\z/D';

	/** @param ?Closure(list<string>):CommandOutput $run a test supplies the command runner; @param ?Closure():bool $running whether CrowdSec runs */
	public function __construct(private ?Closure $run = null, private ?Closure $running = null) {}

	private function isRunning(): bool {
		return $this->running === null || ($this->running)();
	}

	/** @param list<string> $arguments */
	private function exec(array $arguments, bool $needsApi): ?CommandOutput {
		if ($needsApi && !$this->isRunning()) return null;
		$argv = ['/usr/bin/timeout', '10', self::BINARY, ...$arguments];
		try {
			return $this->run === null ? CommandOutput::read($argv, 8388608, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin', 'HOME' => '/root'])
				: ($this->run)($argv);
		} catch (RuntimeException) {
			return null;
		}
	}

	/** @return ?list<array> the decoded JSON list, null when CrowdSec cannot be asked */
	private function json(array $arguments, bool $needsApi): ?array {
		$out = $this->exec($arguments, $needsApi);
		if ($out === null || $out->exitCode !== 0) return null;
		$decoded = json_decode($out->stdout, true, 32);
		return is_array($decoded) ? $decoded : [];
	}

	/** A field of a cscli object; releases differ in the case of the key. */
	private static function field(array $row, string $key): string {
		$value = $row[$key] ?? $row[ucfirst($key)] ?? $row[strtoupper($key)] ?? '';
		return is_scalar($value) ? (string)$value : '';
	}

	/**
	 * Active decisions as a flat list. `cscli decisions list -o json` returns alerts that each carry a `decisions` array; older
	 * releases returned the decisions themselves. `--limit 0` lifts the default cap of 100; `--all` adds the community blocklist.
	 * @return ?list<array{id:string,value:string,scope:string,type:string,origin:string,scenario:string,duration:string}>
	 */
	public function decisions(bool $community = false): ?array {
		$decoded = $this->json(['decisions', 'list', '--limit', '0', ...($community ? ['--all'] : []), '-o', 'json'], true);
		if ($decoded === null) return null;
		$rows = [];
		foreach ($decoded as $item) {
			if (!is_array($item)) continue;
			foreach (isset($item['decisions']) && is_array($item['decisions']) ? $item['decisions'] : [$item] as $decision) {
				if (!is_array($decision)) continue;
				$rows[] = ['id' => self::field($decision, 'id'), 'value' => self::field($decision, 'value'), 'scope' => self::field($decision, 'scope'),
					'type' => self::field($decision, 'type'), 'origin' => self::field($decision, 'origin'),
					'scenario' => self::field($decision, 'scenario'), 'duration' => self::field($decision, 'duration')];
			}
		}
		return $rows;
	}

	/** @return ?list<array{id:string,scenario:string,source:string,scope:string,country:string,asn:string,events:int,created:string,decisions:int,simulated:bool}> */
	public function alerts(): ?array {
		$decoded = $this->json(['alerts', 'list', '--limit', '200', '-o', 'json'], true);
		if ($decoded === null) return null;
		$rows = [];
		foreach ($decoded as $alert) {
			if (!is_array($alert)) continue;
			$source = is_array($alert['source'] ?? null) ? $alert['source'] : [];
			$rows[] = ['id' => self::field($alert, 'id'), 'scenario' => self::field($alert, 'scenario'), 'source' => self::field($source, 'value') ?: self::field($source, 'ip'),
				'scope' => self::field($source, 'scope'), 'country' => self::field($source, 'cn'), 'asn' => self::field($source, 'as_name'),
				'events' => (int)($alert['events_count'] ?? 0), 'created' => self::field($alert, 'created_at'),
				'decisions' => is_array($alert['decisions'] ?? null) ? count($alert['decisions']) : 0, 'simulated' => ($alert['simulated'] ?? false) === true];
		}
		return $rows;
	}

	/** The hub items of one kind (collections, parsers or scenarios). @return ?list<array{name:string,status:string,version:string,description:string}> */
	public function hub(string $kind): ?array {
		if (!in_array($kind, self::HUB, true)) throw new \LogicException('Unknown hub item kind.');
		$decoded = $this->json([$kind, 'list', '-o', 'json'], false);
		if ($decoded === null) return null;
		$items = is_array($decoded[$kind] ?? null) ? $decoded[$kind] : $decoded;
		$rows = [];
		foreach ($items as $item) {
			if (!is_array($item) || self::field($item, 'name') === '') continue;
			$rows[] = ['name' => self::field($item, 'name'), 'status' => self::field($item, 'status'),
				'version' => self::field($item, 'local_version') ?: self::field($item, 'version'), 'description' => self::field($item, 'description')];
		}
		return array_slice($rows, 0, self::MAX_ROWS);
	}

	/** @return list<string> the lines of `cscli metrics`, empty when CrowdSec is stopped or has none yet */
	public function metrics(): array {
		$out = $this->exec(['metrics', '-o', 'human'], true);
		if ($out === null || $out->exitCode !== 0) return [];
		return array_slice(preg_split('/\R/', rtrim($out->stdout)) ?: [], 0, 500);
	}

	/** The engine release, e.g. `v1.7.8-freebsd-...`; empty when unknown. */
	public function version(): string {
		$out = $this->exec(['version'], false);
		if ($out === null) return '';
		foreach (preg_split('/\R/', $out->stdout) ?: [] as $line) {
			if (preg_match('/^\s*version:\s*(\S+)/i', $line, $match) === 1) return $match[1];
		}
		return trim(strtok($out->stdout, "\n") ?: '');
	}

	public function deleteDecision(string $id): bool {
		if (preg_match('/\A[0-9]{1,18}\z/D', $id) !== 1) throw new \LogicException('Unknown decision.');
		$out = $this->exec(['decisions', 'delete', '--id', $id], true);
		return $out !== null && $out->exitCode === 0;
	}

	public function enroll(string $token): bool {
		if (preg_match(self::TOKEN, $token) !== 1) throw new \LogicException('Invalid enrollment token.');
		$out = $this->exec(['console', 'enroll', $token], false);
		return $out !== null && $out->exitCode === 0;
	}

	/** Install or remove a hub item after refreshing the hub index. */
	public function change(string $kind, string $verb, string $name): bool {
		if (!in_array($kind, self::HUB, true) || !in_array($verb, ['install', 'remove'], true) || preg_match(self::ITEM, $name) !== 1) {
			throw new \LogicException('Unknown hub item.');
		}
		if ($verb === 'install') $this->exec(['hub', 'update'], false);
		$out = $this->exec([$kind, $verb, $name], false);
		return $out !== null && $out->exitCode === 0;
	}
}
