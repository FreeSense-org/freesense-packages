<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Packages\PackageTables;
use InvalidArgumentException;
use RuntimeException;

/**
 * Blocking of offenders (legacy mode): reads the new alerts of every blocking interface, drops hosts on the pass list and puts the
 * rest into the package's pf table (PfTable, the contract of planning/package-pf-hook.md). A journal remembers when and why each host
 * was blocked so the Blocked page can show it and "Remove blocked hosts after" can lift old blocks.
 */
final class Blocker {
	public const int MAX_READ = 2097152;
	public const int MAX_JOURNAL = 50000;
	public const int BATCH = 256;

	/** @param ?Closure():int $now the clock */
	public function __construct(private Paths $paths, private PfTable $table, private ?Closure $now = null) {}

	private function time(): int {
		return ($this->now ?? static fn(): int => time())();
	}

	/** @return array<string,array{time:int,sid:int,msg:string,uuid:string,src:string}> address => why */
	public function journal(): array {
		$bytes = PrivateFile::read($this->paths->blocked(), 16777216);
		$saved = $bytes === null ? null : json_decode($bytes, true);
		return is_array($saved) ? $saved : [];
	}

	private function save(array $journal): void {
		$dir = dirname($this->paths->blocked());
		if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('The package directory cannot be created.');
		PrivateFile::replace($this->paths->blocked(), json_encode($journal, JSON_THROW_ON_ERROR));
	}

	/** The pass-list addresses of an interface: its list, the default list, or nothing for `none`. @return list<string> */
	public static function passed(Config $c, DOMDocument $doc, array $row): array {
		return match ($row['passlistname']) {
			'none' => [],
			'default' => Lists::addresses($doc, null),
			default => Lists::addresses($doc, $c->record('passlist', $row['passlistname'])),
		};
	}

	/**
	 * The offenders an alert row names for an interface's settings. @return list<string>
	 */
	public static function offenders(array $alert, array $row): array {
		if ($row['block_drops_only'] && $alert['action'] !== 'blocked') return [];
		$found = match ($row['blockoffendersip']) {
			'src' => [$alert['src']], 'dst' => [$alert['dst']], default => [$alert['src'], $alert['dst']],
		};
		return array_values(array_filter($found, static fn(string $ip): bool => $ip !== ''));
	}

	/**
	 * Read what the instances logged since the last sweep and block the offenders.
	 * @param callable(array):?string $device role => device of an interface row
	 * @return array{blocked:int,seen:int}
	 */
	public function sweep(Config $c, DOMDocument $doc, callable $device): array {
		$offsets = $this->offsets();
		$journal = $this->journal();
		$total = ['blocked' => 0, 'seen' => 0];
		$next = $offsets;
		foreach ($c->blocking() as $row) {
			$dev = $device($row);
			if ($dev === null) continue;
			$file = $this->paths->instanceLog($dev, $row['uuid']) . '/eve.json';
			$state = $offsets[$row['uuid']] ?? ['inode' => 0, 'offset' => 0];
			$read = AlertLog::since($file, (int)$state['inode'], (int)$state['offset'], self::MAX_READ);
			$passed = self::passed($c, $doc, $row);
			$fresh = [];
			foreach ($read['lines'] as $line) {
				$alert = AlertLog::parse($line);
				if ($alert === null) continue;
				$total['seen']++;
				foreach (self::offenders($alert, $row) as $ip) {
					if (Lists::covered($ip, $passed) || isset($journal[$ip]) || isset($fresh[$ip])) continue;
					try {
						$ip = PackageTables::accept($ip);
					} catch (InvalidArgumentException) {
						continue;
					}
					$fresh[$ip] = ['time' => $this->time(), 'sid' => $alert['sid'], 'msg' => $alert['msg'], 'uuid' => $row['uuid'], 'src' => $alert['src']];
				}
			}
			foreach (array_chunk(array_keys($fresh), self::BATCH, true) as $batch) {
				$this->table->add($batch, (bool)$row['blockoffenderskill']);
				foreach ($batch as $ip) $journal[$ip] = $fresh[$ip];
				$total['blocked'] += count($batch);
			}
			$next[$row['uuid']] = ['inode' => $read['inode'], 'offset' => $read['offset']];
		}
		$journal = $this->trim($journal);
		if ($total['blocked'] > 0) $this->save($journal);
		$this->saveOffsets(array_intersect_key($next, array_flip(array_column($c->blocking(), 'uuid'))));
		return $total;
	}

	/** Drop the oldest hosts above the table capacity. */
	private function trim(array $journal): array {
		if (count($journal) <= self::MAX_JOURNAL) return $journal;
		uasort($journal, static fn(array $a, array $b): int => $b['time'] <=> $a['time']);
		$drop = array_slice(array_keys($journal), self::MAX_JOURNAL);
		foreach (array_chunk($drop, 1000) as $batch) $this->table->delete($batch);
		return array_slice($journal, 0, self::MAX_JOURNAL, true);
	}

	/** Lift the blocks older than the "remove blocked hosts after" setting. @return int hosts removed */
	public function expire(Config $c): int {
		$age = Spec::AGE_SECONDS[$c->global('rm_blocked')] ?? 0;
		if ($age === 0) return 0;
		$journal = $this->journal();
		$old = array_keys(array_filter($journal, fn(array $e): bool => $e['time'] + $age <= $this->time()));
		if ($old === []) return 0;
		foreach (array_chunk($old, 1000) as $batch) $this->table->delete($batch);
		$this->save(array_diff_key($journal, array_flip($old)));
		return count($old);
	}

	/** Unblock hosts (the Blocked page). @param list<string> $addresses */
	public function remove(array $addresses): int {
		$journal = $this->journal();
		$this->table->delete($addresses);
		$this->save(array_diff_key($journal, array_flip($addresses)));
		return count($addresses);
	}

	public function clear(): void {
		$this->table->flush();
		$this->save([]);
	}

	/** Block one address by hand (the Alerts page). */
	public function add(string $ip, int $sid, string $msg, string $uuid, bool $kill): string {
		$ip = PackageTables::accept($ip);
		$this->table->add([$ip], $kill);
		$journal = $this->journal();
		$journal[$ip] = ['time' => $this->time(), 'sid' => $sid, 'msg' => $msg, 'uuid' => $uuid, 'src' => $ip];
		$this->save($this->trim($journal));
		return $ip;
	}

	private function offsets(): array {
		$bytes = PrivateFile::read($this->paths->offsets(), 65536);
		$saved = $bytes === null ? null : json_decode($bytes, true);
		return is_array($saved) ? $saved : [];
	}

	private function saveOffsets(array $offsets): void {
		$dir = dirname($this->paths->offsets());
		if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('The package directory cannot be created.');
		PrivateFile::replace($this->paths->offsets(), json_encode($offsets, JSON_THROW_ON_ERROR));
	}
}
