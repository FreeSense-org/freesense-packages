<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use FreeSense\Http\Packages\RawGate;

final readonly class TelegrafConfiguration {
	private RawGate $gate;

	public function __construct(private TelegrafCredentials $credentials, ?RawGate $gate = null) { $this->gate = $gate ?? Raw::gate(); }

	/** Whether the raw configuration is present and confirmed on this appliance, so the renderer emits it. */
	public function rawRendered(TelegrafPolicy $policy): bool {
		$items = Raw::items($policy->record());
		return $items !== [] && $this->gate->trusted($items);
	}

	/** @return list<string> what is left out of the generated file */
	public function issues(TelegrafPolicy $policy): array {
		$items = Raw::items($policy->record());
		return $items !== [] && !$this->gate->trusted($items)
			? ['The additional configuration is not confirmed on this appliance and is left out. A user with the Telegraf advanced privilege must confirm it.'] : [];
	}

	public static function inputs(TelegrafPolicy $policy): array {
		$names = ['cpu','disk','diskio','mem','net','processes','swap','system'];
		$settings = $policy->record();
		if ($settings['haproxy']) $names[] = 'haproxy';
		if ($settings['netstat']) $names[] = 'netstat';
		if ($settings['ping'] && $settings['pingHosts'] !== []) $names[] = 'ping';
		return $names;
	}

	private static function string(#[\SensitiveParameter] string $s): string {
		// Add the dollar as TOML Unicode data after Telegraf's environment interpolation stage.
		return str_replace('$', '\\u0024', json_encode($s, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
	}

	public function render(TelegrafPolicy $policy, ?string $instance = null): string {
		$settings = $policy->record();
		$interval = self::string($settings['interval'] . 's');
		$lines = ['[agent]', 'interval = ' . $interval, 'round_interval = true', 'flush_interval = ' . $interval];
		if ($settings['shortHostname']) $lines[] = 'hostname = ' . self::string($settings['hostname']);
		foreach (self::inputs($policy) as $input) {
			$lines[] = "[[inputs.$input]]";
			if ($input === 'cpu') array_push($lines, 'percpu = true', 'totalcpu = true', 'fieldexclude = ["time_*"]');
			if ($input === 'disk') $lines[] = 'ignore_fs = ["tmpfs", "devtmpfs", "devfs"]';
			if ($input === 'haproxy') $lines[] = 'servers = [' . self::string('http://127.0.0.1:' . $settings['haproxyPort'] . '/haproxy/haproxy_stats.php?haproxystats=1') . ']';
			// BSD ping has no deadline option.
			if ($input === 'ping') array_push($lines, 'urls = [' . implode(', ',array_map(self::string(...),$settings['pingHosts'])) . ']', 'deadline = 0');
		}
		$host = str_contains($settings['host'], ':') ? '[' . $settings['host'] . ']' : $settings['host'];
		$endpoint = $host . ':' . $settings['port'];
		if ($settings['output'] === 'elasticsearch') {
			array_push($lines, '[[outputs.elasticsearch]]', 'enable_sniffer = false', 'health_check_interval = "10s"', 'index_name = "telegraf-%Y.%m.%d"',
				'manage_template = true', 'overwrite_template = false', 'template_name = "telegraf"',
				'urls = [' . self::string($settings['transport'] . '://' . $endpoint) . ']');
			if ($settings['insecureSkipVerify']) $lines[] = 'insecure_skip_verify = true';
		} elseif ($settings['output'] === 'graphite') {
			array_push($lines, '[[outputs.graphite]]', 'servers = [' . self::string($endpoint) . ']',
				'prefix = ' . self::string($settings['prefix']), 'template = "host.tags.measurement.field"',
				'timeout = ' . self::string($settings['timeout'] . 's'));
		} else {
			if ($instance === null || !preg_match('/\A[0-9a-f]{32}\z/',$instance)) throw new \DomainException('A private telemetry generation is required.');
			array_push($lines, '[[outputs.exec]]',
				'command = ["/usr/local/bin/php", "/usr/local/libexec/freesense-telegraf-write", ' . self::string($instance) . ']',
				'timeout = "8s"', 'use_batch_format = true', 'data_format = "influx"');
		}
		// Operator-written directives follow the generated sections, as on the pinned release; the stock config check validates them.
		if ($this->rawRendered($policy)) array_push($lines, '# Additional Raw Options', rtrim(str_replace("\r\n","\n",$settings['rawConfig'])));
		return implode("\n",$lines) . "\n";
	}

	public function writer(TelegrafPolicy $policy): ?string {
		$settings = $policy->record();
		if ($settings['output'] !== 'influxdb') return null;
		$host = str_contains($settings['host'], ':') ? '[' . $settings['host'] . ']' : $settings['host'];
		$url = $settings['transport'] . '://' . $host . ':' . $settings['port'] . '/write?db=' . rawurlencode($settings['database']);
		$lines = ['url = "' . $url . '"', 'proto = "=' . $settings['transport'] . '"'];
		if ($settings['insecureSkipVerify']) $lines[] = 'insecure';
		if ($settings['credential'] !== '') {
			$identity = $settings['username'] . ':' . $this->credentials->password($policy);
			$lines[] = 'user = "' . addcslashes($identity, '\\"') . '"';
		}
		return implode("\n",$lines) . "\n";
	}
}
