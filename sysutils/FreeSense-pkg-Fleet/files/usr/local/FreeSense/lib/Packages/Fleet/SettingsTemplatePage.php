<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\System\TimezoneCatalog;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class SettingsTemplatePage implements PackageQueryPage {
	private ControllerVault $vault;
	private string $config;

	public function __construct() {
		$this->config = getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense';
		$this->vault = new ControllerVault($this->config);
	}

	public function values(): array {
		$dns = (new SettingsTemplates($this->vault))->view();
		foreach (['time','snmp','syslog'] as $kind) $dns[$kind] = $this->queryValues(['kind'=>$kind]);
		return $dns;
	}

	public function queryValues(array $query): array {
		if ($query===[]) return $this->values();
		$domain = TemplateDomain::from($query['kind'] ?? 'dns');
		$view = (new SettingsTemplates($this->vault,$domain))->view();
		$view['zones'] = $domain===TemplateDomain::Time ? array_values(array_intersect((new TimezoneCatalog())->names(),[...timezone_identifiers_list(),'Etc/UTC'])) : [];
		$template = $query['template'] ?? null;
		$q = $query['q'] ?? '';
		$view['templates'] = array_values(array_filter($view['templates'], static fn(array $t): bool =>
			($template === null || $template === $t['id']) && ($q === '' || stripos($t['name'], $q) !== false
				|| in_array($q, [...($t['dnsservers'] ?? []), ...($t['timeservers'] ?? [])], true) || stripos(implode(' ', $t['servers'] ?? []), $q) !== false
				|| stripos((string)($t['syslocation'] ?? ''), $q) !== false)));
		if ($template !== null) $view['nodes'] = array_values(array_filter($view['nodes'], static fn(array $n): bool =>
			in_array($template, $n['templates'], true) || in_array($template, $n['claims'], true)));
		return $view;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$domain = TemplateDomain::Dns;
		foreach ([TemplateDomain::Time,TemplateDomain::Snmp,TemplateDomain::Syslog] as $candidate) {
			$suffix = ucfirst($candidate->value);
			if (str_ends_with($operation,$suffix)) {
				$domain = $candidate;
				$operation = substr($operation,0,-strlen($suffix));
				break;
			}
		}
		$templates = new SettingsTemplates($this->vault,$domain);
		if ($operation === 'delete') {
			$templates->delete($fields['template'], $fields['revision']);
			return ['saved' => true];
		}
		if ($operation === 'save') {
			$templates->save($fields);
			return ['saved' => true];
		}
		return (new SettingsTemplateSync($this->vault,$this->config,domain:$domain))->run($operation, $fields);
	}
}
