<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use RuntimeException;

/** Turns the saved configuration into running instances: files per interface, processes, rule updates. Call with the configuration lock held. */
final readonly class Service {
	public function __construct(private ?Paths $paths = null, private ?Runtime $runtime = null, private ?Closure $fetch = null, private ?Closure $extract = null, private ?RawGate $gate = null) {}

	public static function native(): bool {
		return PHP_OS === 'FreeBSD';
	}

	public function paths(): Paths {
		return $this->paths ?? new Paths();
	}

	/** The record of the confirmed raw pass-through text; the pages and the renderer share it. */
	public function gate(): RawGate {
		return $this->gate ?? Raw::gate($this->paths());
	}

	/** Whether the pass-through text of the interfaces is exactly what a holder of the advanced privilege confirmed (or there is none). */
	public function passthruConfirmed(Config $c): bool {
		return $this->gate()->trusted(Raw::items($c->interfaces()));
	}

	private function runtime(): Runtime {
		return $this->runtime ?? new Runtime($this->paths());
	}

	/** @return array<string,string> role => device of the assigned interfaces */
	public static function devices(DOMDocument $doc): array {
		return array_map(static fn(InterfaceBinding $b): string => $b->device, InterfaceBinding::selectableBindings($doc));
	}

	/** @return list<string> assigned interface roles */
	public static function roles(DOMDocument $doc): array {
		return array_keys(self::devices($doc));
	}

	/** @return array<string,string> role => label of the assigned interfaces */
	public static function labels(DOMDocument $doc): array {
		$labels = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) $labels[$role] = $binding->field('descr') ?: strtoupper($role);
		return $labels;
	}

	public function updater(): Updater {
		return new Updater($this->paths()->rules(), $this->paths()->ruleStatus(), $this->fetch, $this->extract);
	}

	/** The text of a rule category: the downloaded file, else the engine's own rule file. */
	public function ruleText(string $category): ?string {
		if (!Text::fileName($category)) return null;
		foreach ([$this->paths()->rules(), ...$this->paths()->engineDirs()] as $dir) {
			$file = "$dir/$category";
			if (is_file($file) && !is_link($file) && filesize($file) <= 67108864) return (string)file_get_contents($file);
		}
		return null;
	}

	/** The rule categories on the firewall: downloaded files and the engine's own event rules. @return list<string> */
	public function categories(Config $c): array {
		$names = array_keys($this->updater()->categories());
		foreach ($this->paths()->engineDirs() as $dir) {
			foreach (Sources::DEFAULT_RULES as $file) if (is_file("$dir/$file")) $names[] = $file;
		}
		$names = array_unique($names);
		if ($c->global('hide_deprecated_rules')) $names = array_diff($names, Sources::DEPRECATED);
		$g = $c->data['config'];
		$names = array_values(array_filter($names, static fn(string $n): bool => in_array($n, Sources::DEFAULT_RULES, true) || !Sources::disabled($g, $n)));
		sort($names, SORT_NATURAL | SORT_FLAG_CASE);
		return $names;
	}

	public function builder(): RuleBuilder {
		return new RuleBuilder($this->ruleText(...));
	}

	/**
	 * Write the files of an instance (configuration candidate, enforcing rules, threshold file). The candidate becomes the working
	 * configuration only after `$validate` accepted it.
	 * @return array{dir:string,device:string,rules:int,missing:list<string>,logDir:string}
	 */
	public function prepare(Config $c, DOMDocument $doc, array $row, bool $validate): array {
		$device = self::devices($doc)[$row['interface']] ?? throw new RuntimeException('The interface is not assigned.');
		$paths = $this->paths();
		$dir = $paths->instance($row['uuid']);
		$logDir = $paths->instanceLog($device, $row['uuid']);
		foreach ([$dir, $logDir] as $path) {
			if (!is_dir($path) && !@mkdir($path, 0700, true) && !is_dir($path)) throw new RuntimeException('Cannot create the Suricata directories.');
		}
		$built = $this->builder()->build($c, $row);
		$g = $c->data['config'];
		$home = $row['homelistname'] === 'default' ? Lists::addresses($doc, null) : Lists::addresses($doc, $c->record('passlist', $row['homelistname']));
		$external = $row['externallistname'] === 'default' ? null : Lists::addresses($doc, $c->record('passlist', $row['externallistname']));
		$configDir = $paths->rules();
		foreach ([$paths->rules(), ...$paths->engineDirs()] as $candidate) {
			if (is_file("$candidate/classification.config")) {
				$configDir = $candidate;
				break;
			}
		}
		$yaml = Yaml::render($row, $g, ['dir' => $dir, 'logDir' => $logDir, 'device' => $device, 'home' => $home, 'external' => $external,
			'rulesFile' => $dir . '/suricata.rules', 'configDir' => $configDir, 'passthru' => $this->passthruConfirmed($c)]);
		$suppress = $row['suppresslistname'] === 'default' ? null : $c->record('suppress', $row['suppresslistname']);
		PrivateFile::replace($dir . '/suricata.rules', $built['text']);
		PrivateFile::replace($dir . '/threshold.config', $suppress === null ? '' : implode("\n", Text::lines($suppress['rules'])) . "\n");
		PrivateFile::replace($dir . '/device', $device);
		PrivateFile::replace($dir . '/suricata.yaml.candidate', $yaml);
		if ($validate) $this->runtime()->validate($dir . '/suricata.yaml.candidate', $logDir);
		if (!rename($dir . '/suricata.yaml.candidate', $dir . '/suricata.yaml')) throw new RuntimeException('The Suricata configuration could not be installed.');
		return ['dir' => $dir, 'device' => $device, 'rules' => $built['count'], 'missing' => $built['missing'], 'logDir' => $logDir];
	}

	/**
	 * Bring the running instances in line with the configuration: start or restart the enabled ones (or reload their rules), stop the
	 * others, remove what was deleted (when `$only` is null). Every interface is handled; the first failure is reported afterwards.
	 * @return list<array{uuid:string,state:string}>
	 */
	public function apply(Config $c, DOMDocument $doc, bool $reload = false, ?array $only = null): array {
		if (!self::native()) return [];
		$runtime = $this->runtime();
		$devices = self::devices($doc);
		$result = [];
		$failure = null;
		$wanted = [];
		foreach ($c->interfaces() as $row) {
			$wanted[$row['uuid']] = true;
			if ($only !== null && !in_array($row['uuid'], $only, true)) continue;
			$device = $devices[$row['interface']] ?? null;
			try {
				if (!$row['enable'] || $device === null) {
					$old = $this->savedDevice($row['uuid']) ?? $device;
					if ($old !== null) $runtime->stop($row['uuid'], $old);
					$result[] = ['uuid' => $row['uuid'], 'state' => 'stopped'];
					continue;
				}
				$old = $this->savedDevice($row['uuid']);
				if ($old !== null && $old !== $device) $runtime->stop($row['uuid'], $old);
				$this->prepare($c, $doc, $row, true);
				if ($reload && $runtime->reload($row['uuid'], $device)) {
					$result[] = ['uuid' => $row['uuid'], 'state' => 'reloaded'];
				} else {
					$runtime->restart($row['uuid'], $device);
					$result[] = ['uuid' => $row['uuid'], 'state' => 'running'];
				}
			} catch (RuntimeException $error) {
				$failure ??= ($row['descr'] !== '' ? $row['descr'] : $row['interface']) . ': ' . $error->getMessage();
				$result[] = ['uuid' => $row['uuid'], 'state' => 'failed'];
			}
		}
		foreach ($only === null ? glob($this->paths()->db() . '/instances/*', GLOB_ONLYDIR) ?: [] : [] as $stale) {
			$uuid = basename($stale);
			if (isset($wanted[$uuid])) continue;
			$device = $this->savedDevice($uuid);
			try {
				if ($device !== null) $runtime->stop($uuid, $device);
				self::remove($stale);
			} catch (RuntimeException $error) {
				$failure ??= $error->getMessage();
			}
		}
		if ($failure !== null) throw new PackageRefused($failure);
		return $result;
	}

	/** Stop an instance and delete its files (its interface was removed). */
	public function forget(string $uuid): void {
		$dir = $this->paths()->instance($uuid);
		if (!is_dir($dir)) return;
		$device = $this->savedDevice($uuid);
		if (self::native() && $device !== null) $this->runtime()->stop($uuid, $device);
		self::remove($dir);
	}

	private function savedDevice(string $uuid): ?string {
		$bytes = PrivateFile::read($this->paths()->instance($uuid) . '/device', 64);
		return $bytes !== null && InterfaceBinding::validDevice($bytes) ? $bytes : null;
	}

	private static function remove(string $dir): void {
		foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
			$file->isDir() && !$file->isLink() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
		}
		@rmdir($dir);
	}

	/** Stop one instance (the Overview page buttons). */
	public function stop(Config $c, DOMDocument $doc, string $uuid): void {
		$row = $c->interface($uuid) ?? throw new PackageRefused('This Suricata interface no longer exists.');
		if (!self::native()) return;
		$device = self::devices($doc)[$row['interface']] ?? $this->savedDevice($uuid);
		if ($device !== null) $this->runtime()->stop($uuid, $device);
	}

	/** @return list<array{uuid:string,interface:string,device:?string,descr:string,enable:bool,running:bool,rules:?int,blocking:bool}> */
	public function status(Config $c, DOMDocument $doc): array {
		$devices = self::devices($doc);
		$rows = [];
		foreach ($c->interfaces() as $row) {
			$device = $devices[$row['interface']] ?? null;
			$running = false;
			if (self::native() && $device !== null) {
				try {
					$running = $this->runtime()->pid($row['uuid'], $device) !== null;
				} catch (RuntimeException) {
					$running = false;
				}
			}
			$file = $this->paths()->instance($row['uuid']) . '/suricata.rules';
			$rows[] = ['uuid' => $row['uuid'], 'interface' => $row['interface'], 'device' => $device, 'descr' => $row['descr'], 'enable' => $row['enable'], 'running' => $running,
				'rules' => is_file($file) ? substr_count((string)file_get_contents($file), "\n") : null, 'blocking' => $row['blockoffenders']];
		}
		return $rows;
	}

	/**
	 * Download the enabled rule sources (no configuration lock needed) and record the result.
	 * @return array{results:list<array>,changed:bool}
	 */
	public function download(Config $c, bool $force): array {
		$g = $c->data['config'];
		$version = self::native() ? ($this->runtime()->version() ?: '8.0.0') : '8.0.0';
		$results = $this->updater()->run(Sources::enabled($g, $version), $force);
		if ($g['hide_deprecated_rules']) {
			foreach (Sources::DEPRECATED as $file) @unlink($this->paths()->rules() . '/' . $file);
		}
		$this->record($results, time());
		return ['results' => $results, 'changed' => array_any($results, static fn(array $r): bool => $r['state'] === 'updated')];
	}

	/** Whether a rule update is due by the update interval and start time of the global settings. */
	public function updateDue(Config $c, int $now): bool {
		$interval = Spec::INTERVAL_SECONDS[$c->global('autoruleupdate')] ?? 0;
		if ($interval === 0 || Sources::enabled($c->data['config'], '8.0.0') === []) return false;
		$last = $this->updater()->lastRun();
		if ($last === 0) return true;
		if ($now < $last + $interval - 600) return false;
		// A daily or slower interval starts at the configured time of day.
		return $interval < 86400 || date('H:i', $now) >= $c->global('autoruleupdatetime');
	}

	/** True while a rule update holds the update lock. */
	public function updateRunning(): bool {
		$dir = dirname($this->paths()->lock());
		if (!is_dir($dir)) return false;
		$handle = @fopen($this->paths()->lock(), 'c');
		if ($handle === false) return false;
		$free = flock($handle, LOCK_EX | LOCK_NB);
		if ($free) flock($handle, LOCK_UN);
		fclose($handle);
		return !$free;
	}

	/** The last lines of the update log. @return list<string> */
	public function updateLog(int $lines = 100): array {
		$file = $this->paths()->updateLog();
		if (!is_file($file) || is_link($file)) return [];
		$handle = fopen($file, 'rb');
		if ($handle === false) return [];
		$size = (int)filesize($file);
		fseek($handle, max(0, $size - 65536));
		$text = (string)stream_get_contents($handle, 65536);
		fclose($handle);
		return array_slice(array_map(static fn(string $l): string => preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', ' ', $l) ?? '', explode("\n", rtrim($text))), -$lines);
	}

	/** Append the results of a rule update to the update log. */
	public function record(array $results, int $now): void {
		$dir = dirname($this->paths()->updateLog());
		if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) return;
		$lines = '';
		foreach ($results as $r) $lines .= date('Y-m-d H:i:s', $now) . " {$r['label']}: {$r['state']} - {$r['message']}\n";
		if ($results === []) $lines = date('Y-m-d H:i:s', $now) . " No rule sources are switched on.\n";
		file_put_contents($this->paths()->updateLog(), $lines, FILE_APPEND | LOCK_EX);
	}

	/** The interface records without categories that belong to a switched-off source or are deprecated. */
	public static function pruned(Config $c): array {
		$g = $c->data['config'];
		$rows = $c->interfaces();
		foreach ($rows as &$row) {
			$row['rulesets'] = array_values(array_filter($row['rulesets'], static fn(string $r): bool => !Sources::disabled($g, $r)
				&& !($g['hide_deprecated_rules'] && in_array($r, Sources::DEPRECATED, true))));
		}
		return $rows;
	}
}
