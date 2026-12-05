<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use FreeSense\Http\Packages\{PackagePage, PackageRefused};

/** Status > Web Gateway > Diagnostics: the installed Squid, its helper programs, a syntax check of the live configuration, and the firewall hook outcome. */
final readonly class DiagnosticsPage implements PackagePage {
	private Gateway $gateway;

	public function __construct(?Gateway $gateway = null) {
		$this->gateway = $gateway ?? new Gateway();
	}

	public function values(): array {
		$doc = $this->gateway->store->document();
		[$settings, $context] = $this->gateway->load($doc);
		return ['revision' => Gateway::revision($settings, $context), 'squid' => $this->gateway->service->version(), 'helpers' => Service::helpers(),
			'antivirus' => $this->gateway->installedAntivirus(), 'hook' => Hook::last(), 'status' => $this->gateway->service->status($settings),
			'configuration' => is_file($this->gateway->service->confFile()), 'enabled' => $settings['enable'] === 'on'];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		switch ($operation) {
			case 'test':
				$result = $this->gateway->service->test();
				if (!$result['ok']) {
					throw new PackageRefused($result['output'] === '' ? 'There is no Web Gateway configuration to check yet.' : 'Squid rejected the live configuration: ' . $result['output']);
				}
				return ['valid' => true];
			case 'hook':
				return ['scheduled' => Hook::schedule()];
		}
		throw new \InvalidArgumentException('Unknown Web Gateway operation.');
	}
}
