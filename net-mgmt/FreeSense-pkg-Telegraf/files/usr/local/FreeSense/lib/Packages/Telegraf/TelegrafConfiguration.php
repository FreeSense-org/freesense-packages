<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

final readonly class TelegrafConfiguration {
	public function __construct(private TelegrafCredentials $credentials) {}

	public static function inputs(TelegrafPolicy $policy): array {
		$names = ['cpu','disk','diskio','mem','net','processes','swap','system'];
		if ($policy->record()['netstat']) $names[] = 'netstat';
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
		}
		$host = str_contains($settings['host'], ':') ? '[' . $settings['host'] . ']' : $settings['host'];
		$endpoint = $host . ':' . $settings['port'];
		if ($settings['output'] === 'graphite') {
			array_push($lines, '[[outputs.graphite]]', 'servers = [' . self::string($endpoint) . ']',
				'prefix = ' . self::string($settings['prefix']), 'template = "host.tags.measurement.field"',
				'timeout = ' . self::string($settings['timeout'] . 's'));
		} else {
			if ($instance === null || !preg_match('/\A[0-9a-f]{32}\z/',$instance)) throw new \DomainException('A private telemetry generation is required.');
			array_push($lines, '[[outputs.exec]]',
				'command = ["/usr/local/bin/php", "/usr/local/libexec/freesense-telegraf-write", ' . self::string($instance) . ']',
				'timeout = "8s"', 'use_batch_format = true', 'data_format = "influx"');
		}
		return implode("\n",$lines) . "\n";
	}

	public function writer(TelegrafPolicy $policy): ?string {
		$settings = $policy->record();
		if ($settings['output'] !== 'influxdb') return null;
		$host = str_contains($settings['host'], ':') ? '[' . $settings['host'] . ']' : $settings['host'];
		$url = $settings['transport'] . '://' . $host . ':' . $settings['port'] . '/write?db=' . rawurlencode($settings['database']);
		$lines = ['url = "' . $url . '"', 'proto = "=' . $settings['transport'] . '"'];
		if ($settings['credential'] !== '') {
			$identity = $settings['username'] . ':' . $this->credentials->password($policy);
			$lines[] = 'user = "' . addcslashes($identity, '\\"') . '"';
		}
		return implode("\n",$lines) . "\n";
	}
}
