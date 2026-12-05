<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use Closure;
use RuntimeException;

/** The loopback management API of AdGuard Home. The transport is replaceable so tests need no daemon. */
final readonly class ShieldApi {
	private Closure $transport;

	/** @param ?Closure(string $method,string $url,?string $body):string $transport returns the response body or throws */
	public function __construct(private int $port, ?Closure $transport = null) {
		$this->transport = $transport ?? static function (string $method, string $url, ?string $body): string {
			$context = stream_context_create(['http' => ['method' => $method, 'timeout' => 3.0, 'ignore_errors' => true, 'follow_location' => 0,
				'header' => $body === null ? '' : "Content-Type: application/json\r\n", 'content' => $body ?? '']]);
			$response = @file_get_contents($url, false, $context, 0, 8388608);
			if ($response === false) throw new RuntimeException('Threat Shield is not answering.');
			return $response;
		};
	}

	private function call(string $method, string $path, ?array $payload = null): array {
		$body = ($this->transport)($method, 'http://127.0.0.1:' . $this->port . $path, $payload === null ? null : json_encode($payload, JSON_THROW_ON_ERROR));
		if ($body === '') return [];
		$decoded = json_decode($body, true);
		return is_array($decoded) ? $decoded : [];
	}

	public function stats(): array {
		return $this->call('GET', '/control/stats');
	}

	public function status(): array {
		return $this->call('GET', '/control/status');
	}

	/** @param string $status one of all, filtered, blocked, allowed, processed */
	public function queryLog(int $limit, int $offset, string $search, string $status): array {
		$query = ['limit' => $limit, 'offset' => $offset];
		if ($search !== '') $query['search'] = $search;
		if ($status !== 'all') $query['response_status'] = $status;
		return $this->call('GET', '/control/querylog?' . http_build_query($query));
	}

	public function protection(bool $enabled, int $durationMs = 0): void {
		$this->call('POST', '/control/protection', ['enabled' => $enabled] + ($durationMs > 0 ? ['duration' => $durationMs] : []));
	}

	public function refreshFilters(): void {
		$this->call('POST', '/control/filtering/refresh', ['whitelist' => true]);
	}

	public function clearStats(): void {
		$this->call('POST', '/control/stats_reset');
	}

	public function clearQueryLog(): void {
		$this->call('POST', '/control/querylog_clear');
	}

	/** The summary of the page: counters, the top lists and the answer time. */
	public static function summary(array $stats): array {
		$top = static function (mixed $rows): array {
			$out = [];
			foreach (is_array($rows) ? $rows : [] as $row) {
				foreach (is_array($row) ? $row : [] as $name => $count) {
					if (is_string($name) && is_int($count)) $out[] = ['name' => $name, 'count' => $count];
				}
			}
			return array_slice($out, 0, 10);
		};
		$queries = max(0, (int)($stats['num_dns_queries'] ?? 0));
		$blocked = max(0, (int)($stats['num_blocked_filtering'] ?? 0));
		return ['queries' => $queries, 'blocked' => $blocked, 'safebrowsing' => max(0, (int)($stats['num_replaced_safebrowsing'] ?? 0)),
			'parental' => max(0, (int)($stats['num_replaced_parental'] ?? 0)), 'safesearch' => max(0, (int)($stats['num_replaced_safesearch'] ?? 0)),
			'percent' => $queries > 0 ? round(100 * $blocked / $queries, 1) : 0.0, 'averageMs' => round(1000 * (float)($stats['avg_processing_time'] ?? 0), 1),
			'topQueried' => $top($stats['top_queried_domains'] ?? []), 'topBlocked' => $top($stats['top_blocked_domains'] ?? []),
			'topClients' => $top($stats['top_clients'] ?? [])];
	}

	/** blocked (a list or rule), rewritten, allowed (including an allow rule) or processed. */
	public static function statusOf(string $reason): string {
		return match (true) {
			str_starts_with($reason, 'Filtered') => 'blocked',
			str_starts_with($reason, 'Rewrite') => 'rewritten',
			str_starts_with($reason, 'NotFiltered') => 'allowed',
			default => 'processed',
		};
	}

	/** Rows of the query log reduced to what the page shows. */
	public static function rows(array $log): array {
		$rows = [];
		foreach ($log['data'] ?? [] as $entry) {
			if (!is_array($entry)) continue;
			$reason = (string)($entry['reason'] ?? '');
			$rows[] = ['time' => (string)($entry['time'] ?? ''), 'domain' => (string)($entry['question']['name'] ?? ''), 'type' => (string)($entry['question']['type'] ?? ''),
				'client' => (string)($entry['client'] ?? ''), 'status' => self::statusOf($reason),
				'reason' => $reason, 'upstream' => (string)($entry['upstream'] ?? ''), 'elapsedMs' => round((float)($entry['elapsedMs'] ?? 0), 1),
				'cached' => (bool)($entry['cached'] ?? false)];
		}
		return $rows;
	}
}
