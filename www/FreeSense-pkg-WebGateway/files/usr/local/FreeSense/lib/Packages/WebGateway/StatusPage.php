<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use FreeSense\Http\Packages\{PackageQueryPage, PackageServiceStatus};

/** Status > Web Gateway: service state, listeners, firewall redirect state, feed freshness and the latest log lines. */
final readonly class StatusPage implements PackageQueryPage, PackageServiceStatus {
	public const int LOG_BYTES = 65536;
	public const int LOG_LINES = 100;

	private Gateway $gateway;

	public function __construct(?Gateway $gateway = null) {
		$this->gateway = $gateway ?? new Gateway();
	}

	public function serviceState(): string {
		[$settings] = $this->gateway->load($this->gateway->store->document());
		$state = $this->gateway->service->status($settings)['state'];
		return $state === 'disabled' ? 'stopped' : $state;
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	/** @return list<string> the newest log lines, at most LOG_LINES, matching the filter text */
	public static function tail(string $path, string $filter): array {
		$size = @filesize($path);
		$handle = $size === false ? false : @fopen($path, 'rb');
		if ($handle === false) {
			return [];
		}
		fseek($handle, max(0, $size - self::LOG_BYTES));
		$text = (string)fread($handle, self::LOG_BYTES);
		fclose($handle);
		$lines = array_values(array_filter(explode("\n", $text), static fn(string $line): bool => $line !== '' && ($filter === '' || stripos($line, $filter) !== false)));
		return array_map(static fn(string $line): string => preg_replace('/[^\x20-\x7e]/', '?', $line), array_slice($lines, -self::LOG_LINES));
	}

	public function queryValues(array $query): array {
		$doc = $this->gateway->store->document();
		[$settings, $context] = $this->gateway->load($doc);
		$status = $this->gateway->service->status($settings);
		$filter = trim((string)($query['q'] ?? ''));
		return ['status' => $status, 'enabled' => $settings['enable'] === 'on', 'revision' => Gateway::revision($settings, $context),
			'listeners' => array_map(Renderer::describe(...), (new Renderer($settings, $context))->listeners(Service::CONF_DIR . '/freesense.d')),
			'modes' => $settings['listener_modes'], 'tls_mode' => $settings['tls_mode'], 'auth_mode' => $settings['auth_mode'], 'failure_policy' => $settings['failure_policy'],
			'hook' => Hook::last(), 'feeds' => ['enabled' => $settings['feeds_enable'] === 'on', 'compiled' => $this->gateway->service->feeds()->status()],
			'antivirus' => $settings['local_av_enable'] === 'on', 'icap' => $settings['icap_enable'] === 'on',
			'log' => $settings['access_log'] === 'on' ? self::tail(Renderer::LOG_FILE, $filter) : null, 'filter' => $filter];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new \InvalidArgumentException('Unknown Web Gateway operation.');
	}
}
