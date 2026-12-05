<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Status > Suricata > Logs: the log files of each interface (view, empty, delete) and the log management settings. */
final readonly class LogsPage implements PackageQueryPage {
	public const int VIEW_BYTES = 262144;
	public const array FILES = ['suricata.log', 'alerts.log', 'eve.json', 'http.log', 'tls.log', 'stats.log', 'block.log', 'sid_changes.log', 'files-json.log'];

	private Store $suricata;

	public function __construct(?Store $suricata = null) {
		$this->suricata = $suricata ?? new Store();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	/** @return array<string,array{dir:string,descr:string}> uuid => log directory and name */
	private function dirs(Config $c, DOMDocument $doc): array {
		$devices = Service::devices($doc);
		$labels = Service::labels($doc);
		$dirs = [];
		foreach ($c->interfaces() as $row) {
			$device = $devices[$row['interface']] ?? null;
			if ($device === null) continue;
			$dirs[$row['uuid']] = ['dir' => $this->suricata->service->paths()->instanceLog($device, $row['uuid']), 'descr' => $row['descr'] !== '' ? $row['descr'] : ($labels[$row['interface']] ?? $row['interface'])];
		}
		return $dirs;
	}

	public function queryValues(array $query): array {
		$doc = $this->suricata->store->document();
		$c = $this->suricata->config($doc);
		$dirs = $this->dirs($c, $doc);
		$uuid = isset($dirs[$query['uuid'] ?? '']) ? $query['uuid'] : (array_key_first($dirs) ?? '');
		$file = in_array($query['file'] ?? '', [...self::FILES, 'update'], true) ? $query['file'] : 'suricata.log';
		$result = ['revision' => $c->revision(), 'interfaces' => array_map(static fn(string $u, array $d): array => ['uuid' => $u, 'descr' => $d['descr']], array_keys($dirs), $dirs),
			'uuid' => $uuid, 'file' => $file, 'files' => [], 'text' => '', 'truncated' => false];
		foreach (Spec::maintenanceKeys() as $key) $result[$key] = $c->global($key);
		if ($file === 'update') {
			$result['text'] = implode("\n", $this->suricata->service->updateLog(500));
			return $result;
		}
		if ($uuid === '') return $result;
		$dir = $dirs[$uuid]['dir'];
		foreach (self::FILES as $name) {
			$path = "$dir/$name";
			if (is_file($path) && !is_link($path)) $result['files'][] = ['name' => $name, 'size' => (int)filesize($path), 'time' => (int)filemtime($path)];
		}
		$path = "$dir/$file";
		if (is_file($path) && !is_link($path)) {
			$size = (int)filesize($path);
			$handle = fopen($path, 'rb');
			if ($handle !== false) {
				fseek($handle, max(0, $size - self::VIEW_BYTES));
				$text = (string)stream_get_contents($handle, self::VIEW_BYTES);
				fclose($handle);
				$result['truncated'] = $size > self::VIEW_BYTES;
				$result['text'] = mb_convert_encoding(preg_replace('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', ' ', $text) ?? '', 'UTF-8', 'UTF-8');
			}
		}
		return $result;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'save') {
			$revision = $fields['revision'];
			unset($fields['revision']);
			$this->suricata->commit($doc, $revision, static fn(Config $c): array => ['config' => $c->withGlobal($fields)->data['config']]);
			return ['saved' => true];
		}
		$c = $this->suricata->config($doc);
		$dirs = $this->dirs($c, $doc);
		$dir = $dirs[$fields['uuid']]['dir'] ?? throw new PackageRefused('This Suricata interface no longer exists.');
		if (!in_array($fields['file'], self::FILES, true)) throw new InvalidField('file', 'Choose a log file.');
		$path = $dir . '/' . $fields['file'];
		if (!is_file($path) || is_link($path)) throw new PackageRefused('This log file does not exist.');
		if ($operation === 'clear') {
			file_put_contents($path, '');
		} elseif ($operation === 'delete') {
			unlink($path);
		} else {
			throw new \InvalidArgumentException('Unknown Suricata operation.');
		}
		return ['done' => true];
	}
}
