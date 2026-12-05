<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Status > Threat Shield: health, statistics, top lists and the query log with Allow and Block actions. */
final readonly class StatusPage implements PackageQueryPage {
	public const int PAGE_SIZE = 50;
	public const array LOG_FILTERS = ['all', 'blocked', 'allowed', 'processed'];

	private ShieldStore $shield;

	public function __construct(?ShieldStore $shield = null) {
		$this->shield = $shield ?? new ShieldStore();
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$config = $this->shield->current();
		$status = $this->shield->service->status($config);
		$page = max(1, (int)($query['page'] ?? 1));
		$filter = in_array($query['status'] ?? 'all', self::LOG_FILTERS, true) ? ($query['status'] ?? 'all') : 'all';
		$summary = null;
		$log = ['rows' => [], 'more' => false];
		$problem = '';
		if ($status['running']) {
			try {
				$api = $this->shield->service->api($config);
				$summary = ShieldApi::summary($api->stats());
				$rows = ShieldApi::rows($api->queryLog(self::PAGE_SIZE + 1, ($page - 1) * self::PAGE_SIZE, (string)($query['q'] ?? ''), $filter));
				$log = ['rows' => array_slice($rows, 0, self::PAGE_SIZE), 'more' => count($rows) > self::PAGE_SIZE];
			} catch (RuntimeException $failure) {
				$problem = $failure->getMessage();
			}
		}
		$feeds = $config->records('feeds');
		$have = [];
		try {
			$have = $this->shield->service->updater()->status();
		} catch (RuntimeException) {
			// A damaged status file only hides the list health.
		}
		$enabled = array_filter($feeds, static fn(array $f): bool => $f['enabled']);
		$failing = array_filter($enabled, static fn(array $f): bool => isset($have[$f['id']]) && !$have[$f['id']]['ok']);
		$allowed = array_map(static fn(array $e): string => $e['domain'], $config->records('allowlist'));
		return ['revision' => $config->revision(), 'enable' => $config->get('enable'), 'status' => $status, 'summary' => $summary, 'log' => $log, 'problem' => $problem,
			'querylog_enabled' => $config->get('querylog_enabled'), 'page' => $page,
			'lists' => ['enabled' => count($enabled), 'failing' => count($failing), 'rules' => array_sum(array_map(static fn(array $f): int => (int)($have[$f['id']]['rules'] ?? 0), $enabled)),
				'lastUpdate' => $this->shield->service->updater()->lastUpdate() ?: null],
			'allowed' => $allowed, 'mode' => $config->get('dns_coordination_mode')];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$config = $this->shield->config($doc);
		if (in_array($operation, ['clearLog', 'clearStats'], true)) {
			if (!$this->shield->service->status($config)['running']) throw new PackageRefused('Threat Shield is not running.');
			try {
				$api = $this->shield->service->api($config);
				$operation === 'clearLog' ? $api->clearQueryLog() : $api->clearStats();
			} catch (RuntimeException $failure) {
				throw new PackageRefused($failure->getMessage());
			}
			return ['cleared' => true];
		}
		$domain = ShieldText::domain($fields['domain']) ?? throw new InvalidField('domain', 'Enter a domain name.');
		$this->shield->commit($doc, $fields['revision'], static function (ShieldConfig $config) use ($operation, $domain): array {
			$entries = $config->records('allowlist');
			$rules = ShieldText::lines($config->get('custom_rules'));
			if ($operation === 'allowDomain') {
				if (ShieldText::allowedBy($entries, $domain) === null) $entries[] = AllowlistPage::entry($domain, true, '', 'querylog', time());
				return ['allowlist' => $entries];
			}
			// Block: drop an exact allow entry for the domain and add the rule.
			$entries = array_values(array_filter($entries, static fn(array $e): bool => $e['domain'] !== $domain));
			$rule = '||' . $domain . '^';
			if (!in_array($rule, $rules, true)) $rules[] = $rule;
			return ['allowlist' => $entries, 'custom_rules' => implode("\n", $rules)];
		});
		return ['saved' => true];
	}
}
