<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\Network\Interfaces\InterfaceBinding;
use RuntimeException;

/** Services > Threat Shield: General settings, upstream DNS, filtering, query log, cache and rate limits, with the service controls. */
final readonly class SettingsPage implements PackageServiceStatus {
	/** The settings the page edits, by 1.2 element name. */
	public const array FIELDS = ['enable', 'dns_coordination_mode', 'listen_port', 'interfaces', 'http_port', 'upstream_mode', 'upstreams', 'bootstrap_dns',
		'fallback_dns', 'enable_dnssec', 'safebrowsing_enabled', 'enable_safesearch', 'enable_parental', 'blocking_mode', 'blocking_ipv4', 'blocking_ipv6',
		'block_doh_canary', 'block_icloud_private_relay', 'querylog_enabled', 'querylog_retention', 'anonymize_client_ip', 'ignored_domains',
		'cache_size', 'cache_ttl_min', 'cache_ttl_max', 'cache_optimistic', 'health_test_domain', 'ratelimit', 'rate_limit_subnet_len_ipv4',
		'rate_limit_subnet_len_ipv6', 'rate_limit_whitelist', 'edns_client_subnet'];
	public const array PAUSE_MINUTES = ['5', '30', '60', '240', '1440', '0'];

	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	public function serviceState(): string {
		$state = $this->shield->service->status($this->shield->current())['state'];
		return $state === 'paused' ? 'degraded' : $state;
	}

	public function values(): array {
		$doc = $this->shield->store->document();
		$config = $this->shield->config($doc);
		$status = $this->shield->service->status($config);
		$labels = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) $labels[$role] = $binding->field('descr') ?: strtoupper($role);
		$summary = null;
		if ($status['running']) {
			try {
				$summary = ShieldApi::summary($this->shield->service->api($config)->stats());
			} catch (RuntimeException) {
				$summary = null;
			}
		}
		return array_intersect_key($config->data, array_flip(self::FIELDS)) + ['configured' => $config->configured, 'revision' => $config->revision(),
			'status' => $status, 'summary' => $summary, 'roleLabels' => $labels, 'resolverPort' => ShieldService::resolverPort($doc),
			'lists' => ['total' => count($config->records('feeds')), 'enabled' => count(array_filter($config->records('feeds'), static fn(array $f): bool => $f['enabled'])),
				'rewrites' => count($config->records('rewrites')), 'allowed' => count($config->records('allowlist')), 'profiles' => count($config->records('clients'))]];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$config = $this->shield->config($doc);
		switch ($operation) {
			case 'save':
				$revision = $fields['revision'];
				unset($fields['revision']);
				$this->shield->commit($doc, $revision, static fn(): array => $fields);
				return ['saved' => true];
			case 'restart':
				if (!$config->get('enable')) throw new PackageRefused('Turn Threat Shield on and save before restarting it.');
				$this->shield->service->apply($config, $doc);
				return ['restarted' => true];
			case 'pause':
				$minutes = (int)$fields['minutes'];
				$this->shield->service->pause($config, $minutes * 60);
				return ['paused' => true];
			case 'resume':
				$this->shield->service->resume($config);
				return ['paused' => false];
		}
		throw new \InvalidArgumentException('Unknown Threat Shield operation.');
	}
}
