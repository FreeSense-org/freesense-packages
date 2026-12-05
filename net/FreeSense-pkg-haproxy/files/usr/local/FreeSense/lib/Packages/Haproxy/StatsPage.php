<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use InvalidArgumentException;

/**
 * Stats: what the running HAProxy reports on its control socket. Frontends, backends and servers with their state, the stick-tables
 * (and the content of one), the DNS resolver statistics, and the enable and disable switch of a server, as the pinned stats page offered.
 */
final class StatsPage implements PackageQueryPage {
	private const int MAX_LINES = 2000;
	/** The columns of `show stat` the page keeps. */
	private const array COLUMNS = ['pxname', 'svname', 'qcur', 'scur', 'smax', 'slim', 'stot', 'bin', 'bout', 'dreq', 'ereq', 'econ', 'eresp', 'status', 'weight', 'act', 'bck',
		'chkfail', 'chkdown', 'lastchg', 'downtime', 'check_status', 'rate'];

	public function __construct(private readonly ?ConfigurationStore $store = null, private readonly ?Service $service = null) {}

	private function store(): ConfigurationStore {
		return $this->store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private function service(): Service {
		return $this->service ?? new Service();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	/** @return list<string> */
	private static function lines(?string $reply): array {
		return $reply === null ? [] : array_slice(array_values(array_filter(explode("\n", $reply), static fn(string $line): bool => trim($line) !== '')), 0, self::MAX_LINES);
	}

	/** @return array{frontends:list<array>,backends:list<array>,servers:list<array>} the CSV of `show stat` by section */
	public static function parseStat(string $csv): array {
		$result = ['frontends' => [], 'backends' => [], 'servers' => []];
		$header = null;
		foreach (self::lines($csv) as $line) {
			if (str_starts_with($line, '# ')) {
				$header = explode(',', substr($line, 2));
				continue;
			}
			if ($header === null) {
				continue;
			}
			$cells = explode(',', $line);
			$row = [];
			foreach ($header as $index => $name) {
				if (in_array($name, self::COLUMNS, true)) {
					$row[$name] = $cells[$index] ?? '';
				}
			}
			$group = match ($row['svname'] ?? '') {
				'FRONTEND' => 'frontends', 'BACKEND' => 'backends', default => 'servers',
			};
			$result[$group][] = $row;
		}
		return $result;
	}

	/** @return array<string,array{type:string,size:string,used:string}> the stick-tables of `show table` */
	public static function parseTables(string $reply): array {
		$tables = [];
		foreach (self::lines($reply) as $line) {
			if (preg_match('/\A# table: ([^,]+), type: ([^,]+), size:(\d+), used:(\d+)/', $line, $match) === 1) {
				$tables[$match[1]] = ['type' => $match[2], 'size' => $match[3], 'used' => $match[4]];
			}
		}
		return $tables;
	}

	public function queryValues(array $query): array {
		$doc = $this->store()->document();
		$service = $this->service();
		$enabled = Service::enabled($doc);
		$running = $enabled && $service->pid() !== null;
		$view = (string)($query['view'] ?? '');
		$result = ['view' => $view, 'enabled' => $enabled, 'running' => $running, 'frontends' => [], 'backends' => [], 'servers' => [], 'tables' => [], 'lines' => [], 'table' => '',
			'message' => $enabled ? ($running ? '' : 'HAProxy is not running.') : 'HAProxy is not enabled.'];
		if ($running) {
			$tables = self::parseTables((string)$service->command('show table'));
			$result['tables'] = $tables;
			if ($view === 'resolvers') {
				$result['lines'] = self::lines($service->command('show resolvers globalresolvers'));
			} elseif ($view === 'table') {
				$name = (string)($query['table'] ?? '');
				if (!isset($tables[$name])) {
					throw new InvalidArgumentException('Select a listed stick-table.');
				}
				$result['table'] = $name;
				$result['lines'] = self::lines($service->command('show table ' . $name));
			} else {
				$result = array_merge($result, self::parseStat((string)$service->command('show stat')));
			}
		}
		$result['revision'] = hash('sha256', json_encode($result, JSON_THROW_ON_ERROR));
		return $result;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'setServer') {
			throw new InvalidArgumentException('Unknown HAProxy stats operation.');
		}
		$backend = (string)($fields['backend'] ?? '');
		$server = (string)($fields['server'] ?? '');
		$action = (string)($fields['action'] ?? '');
		if (preg_match('/\A[A-Za-z0-9._-]{1,128}\z/', $backend) !== 1 || preg_match('/\A[A-Za-z0-9._-]{1,128}\z/', $server) !== 1 || !in_array($action, ['enable', 'disable'], true)) {
			throw new InvalidArgumentException('Select a listed server.');
		}
		$service = $this->service();
		if ($service->pid() === null) {
			throw new PackageRefused('HAProxy is not running.');
		}
		$reply = $service->command($action . ' server ' . $backend . '/' . $server);
		if ($reply === null || trim($reply) !== '') {
			throw new PackageRefused('HAProxy did not change the server.');
		}
		return ['message' => $action === 'enable' ? 'The server is enabled.' : 'The server is disabled.'];
	}
}
