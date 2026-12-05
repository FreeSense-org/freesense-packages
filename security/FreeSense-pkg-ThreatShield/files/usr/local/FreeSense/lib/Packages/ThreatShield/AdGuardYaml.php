<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

/** The AdGuard Home configuration (schema 34, AdGuard Home 0.107) for a Threat Shield configuration. Pure: no file or system access. */
final readonly class AdGuardYaml {
	public const string PROBE = 'blocked.threatshield.test';
	public const int PROXY_PORT = 5354;
	public const array SAFE_SEARCH = ['bing', 'duckduckgo', 'ecosia', 'google', 'pixabay', 'yandex', 'youtube'];

	/**
	 * @param array $d configuration data (ShieldConfig::$data)
	 * @param list<string> $bindHosts addresses AdGuard Home listens on (empty = every address)
	 * @param string $domain system domain, answered by the DNS Resolver in primary mode
	 * @param int $resolverPort port of the DNS Resolver behind Threat Shield in primary mode
	 * @param int $pausedUntil unix time protection stays off (0 = on; -1 = paused without an end)
	 */
	public function __construct(private array $d, private string $filterDir, private array $bindHosts = [], private string $domain = 'localdomain',
		private int $resolverPort = 5335, private int $pausedUntil = 0) {}

	public function listenPort(): int {
		return $this->d['dns_coordination_mode'] === 'proxy' ? self::PROXY_PORT : $this->d['listen_port'];
	}

	/** Addresses to listen on: loopback for proxy mode, every address or the chosen interfaces' addresses. */
	public static function bindHosts(array $d, array $roleAddresses): array {
		if ($d['dns_coordination_mode'] === 'proxy') return ['127.0.0.1'];
		if ($d['interfaces'] === []) return ['0.0.0.0'];
		$hosts = ['127.0.0.1'];
		foreach ($d['interfaces'] as $role) array_push($hosts, ...($roleAddresses[$role] ?? []));
		return array_values(array_unique($hosts));
	}

	/** Local file of a list: the downloaded copy AdGuard Home reads. */
	public static function feedFile(string $dir, string $url): string {
		return $dir . '/feed_' . md5($url) . '.txt';
	}

	/** @return array<string,int> list id => AdGuard Home filter id. */
	private function filterIds(): array {
		$ids = $used = [];
		foreach ($this->d['feeds'] as $feed) {
			$id = (crc32($feed['id'] . '|' . $feed['url']) & 0x7fffffff) ?: 1;
			while (isset($used[$id])) $id = (($id + 1) & 0x7fffffff) ?: 1;
			$used[$id] = true;
			$ids[$feed['id']] = $id;
		}
		return $ids;
	}

	private static function bool(bool $value): string {
		return $value ? 'true' : 'false';
	}

	private static function seq(array $items, string $indent): string {
		$out = '';
		foreach ($items as $item) $out .= "\n$indent- " . ShieldText::yaml((string)$item);
		return $out === '' ? ' []' : $out;
	}

	private function schedule(bool $enabled, string $zone, array $days, string $indent): string {
		if (!$enabled || $days === []) return "{$indent}time_zone: " . ShieldText::yaml($zone === '' ? 'Local' : $zone);
		$out = "{$indent}time_zone: " . ShieldText::yaml($zone);
		foreach ($days as $day) {
			$out .= "\n{$indent}{$day['day']}:\n{$indent}  start: " . self::duration($day['start']) . "\n{$indent}  end: " . self::duration($day['end']);
		}
		return $out;
	}

	/** "HH:MM" as the Go duration AdGuard Home keeps in its schedule. */
	private static function duration(string $clock): string {
		[$h, $m] = array_map('intval', explode(':', $clock));
		return ($h === 0 && $m === 0) ? '0s' : ($h > 0 ? $h . 'h' : '') . ($m > 0 ? $m . 'm' : '');
	}

	private function safeSearch(string $indent): string {
		$out = '';
		foreach (self::SAFE_SEARCH as $provider) $out .= "\n{$indent}{$provider}: true";
		return $out;
	}

	private function userRules(): array {
		$d = $this->d;
		// Allowlist entries first: an $important allow beats every list, the anti-bypass rules and the custom rules.
		$rules = ShieldText::allowRules($d['allowlist']);
		if ($d['block_doh_canary']) $rules[] = '||use-application-dns.net^';
		if ($d['block_icloud_private_relay']) array_push($rules, '||mask.icloud.com^', '||mask-h2.icloud.com^');
		$rules[] = '||' . self::PROBE . '^';
		return [...$rules, ...ShieldText::lines($d['custom_rules'])];
	}

	private function upstreams(): array {
		$upstreams = ShieldText::lines($this->d['upstreams']);
		if ($this->d['dns_coordination_mode'] === 'primary') {
			$local = '127.0.0.1:' . $this->resolverPort;
			array_push($upstreams, "[/{$this->domain}/]$local", "[/in-addr.arpa/]$local", "[/ip6.arpa/]$local");
		}
		return $upstreams;
	}

	private function clients(): string {
		$d = $this->d;
		$out = '';
		foreach ($d['clients'] as $client) {
			$filtering = $client['filtering'];
			$off = $filtering === 'off';
			$own = $client['schedule_enable'];
			$services = array_values(array_filter($client['blocked_services'], static fn(string $s): bool => isset(ServiceCatalog::all()[$s])));
			$out .= "\n    - name: " . ShieldText::yaml($client['name']) . "\n      ids:" . self::seq($client['ids'], '        ');
			// A client without the global settings would lose safe browsing, parental control and SafeSearch: copy the global values.
			$out .= "\n      use_global_settings: " . self::bool($filtering === 'inherit')
				. "\n      filtering_enabled: " . self::bool(!$off)
				. "\n      parental_enabled: " . self::bool(!$off && $d['enable_parental'])
				. "\n      safebrowsing_enabled: " . self::bool(!$off && $d['safebrowsing_enabled'])
				. "\n      safe_search:\n        enabled: " . self::bool(!$off && $d['enable_safesearch']) . $this->safeSearch('        ')
				. "\n      use_global_blocked_services: " . self::bool($services === [] && !$own)
				. "\n      blocked_services:\n        schedule:\n" . $this->schedule($own, $client['schedule_tz'], $client['schedule_days'], '          ')
				. "\n        ids:" . self::seq($services, '          ');
		}
		return $out === '' ? ' []' : $out;
	}

	private function feeds(string $kind): string {
		$ids = $this->filterIds();
		$out = '';
		foreach ($this->d['feeds'] as $feed) {
			if ($feed['kind'] !== $kind) continue;
			$out .= "\n  - enabled: " . self::bool($feed['enabled']) . "\n    url: " . ShieldText::yaml(self::feedFile($this->filterDir, $feed['url']))
				. "\n    name: " . ShieldText::yaml($feed['name']) . "\n    id: {$ids[$feed['id']]}";
		}
		return $out === '' ? ' []' : $out;
	}

	private function rewrites(): string {
		$out = '';
		foreach ($this->d['rewrites'] as $rewrite) {
			$out .= "\n    - domain: " . ShieldText::yaml($rewrite['domain']) . "\n      answer: " . ShieldText::yaml($rewrite['answer'])
				. "\n      enabled: " . self::bool($rewrite['enabled']);
		}
		return $out === '' ? ' []' : $out;
	}

	public function render(): string {
		$d = $this->d;
		$binds = $this->bindHosts === [] ? ['0.0.0.0'] : $this->bindHosts;
		$paused = $this->pausedUntil !== 0;
		$until = $this->pausedUntil > 0 ? ShieldText::yaml(gmdate('Y-m-d\TH:i:s\Z', $this->pausedUntil)) : 'null';
		$whitelist = ShieldText::items($d['rate_limit_whitelist']);
		$ignored = ['||' . self::PROBE . '^', ...ShieldText::lines($d['ignored_domains'])];
		$hours = FeedCatalog::INTERVALS[$d['feed_update_interval']];
		$primary = $d['dns_coordination_mode'] === 'primary';
		$yaml = "# FreeSense Threat Shield generated configuration\n# Do not edit manually - managed from the FreeSense WebUI\n"
			. "http:\n  address: 127.0.0.1:{$d['http_port']}\n  session_ttl: 720h\n  pprof:\n    port: 6060\n    enabled: false\n"
			. "auth_attempts: 5\nblock_auth_min: 15\nhttp_proxy: \"\"\nlanguage: en\ntheme: auto\nusers: []\n\n"
			. "dns:\n  bind_hosts:" . self::seq($binds, '    ') . "\n  port: {$this->listenPort()}\n  upstream_dns:" . self::seq($this->upstreams(), '    ')
			. "\n  upstream_dns_file: \"\"\n  bootstrap_dns:" . self::seq(ShieldText::lines($d['bootstrap_dns']), '    ')
			. "\n  fallback_dns:" . self::seq(ShieldText::lines($d['fallback_dns']), '    ')
			. "\n  fastest_timeout: 1s\n  ratelimit: {$d['ratelimit']}\n  ratelimit_subnet_len_ipv4: {$d['rate_limit_subnet_len_ipv4']}"
			. "\n  ratelimit_subnet_len_ipv6: {$d['rate_limit_subnet_len_ipv6']}\n  ratelimit_whitelist:" . self::seq($whitelist, '    ')
			. "\n  edns_client_subnet:\n    custom_ip: \"\"\n    enabled: " . self::bool($d['edns_client_subnet']) . "\n    use_custom: false"
			. "\n  max_goroutines: 300\n  handle_ddr: true\n  serve_http3: false\n  use_http3_upstreams: false\n  use_dns64: false"
			. "\n  enable_dnssec: " . self::bool($d['enable_dnssec']) . "\n  cache_size: " . ($d['cache_size'] * 1048576)
			. "\n  cache_ttl_min: {$d['cache_ttl_min']}\n  cache_ttl_max: {$d['cache_ttl_max']}\n  cache_optimistic: " . self::bool($d['cache_optimistic'])
			. "\n  bogus_nxdomain: []\n  upstream_mode: " . ShieldText::yaml($d['upstream_mode']) . "\n  use_private_ptr_resolvers: true"
			. "\n  local_ptr_upstreams:" . ($primary ? "\n    - 127.0.0.1:{$this->resolverPort}" : ' []')
			. "\n\ntls:\n  enabled: false\n  server_name: \"\"\n  force_https: false\n  port_https: 443\n  port_dns_over_tls: 853\n  port_dns_over_quic: 853"
			. "\n  port_dnscrypt: 0\n  dnscrypt_config_file: \"\"\n  allow_unencrypted_doh: true\n  certificate_chain: \"\"\n  private_key: \"\"\n"
			. "\nfiltering:\n  filtering_enabled: true\n  protection_enabled: " . self::bool(!$paused) . "\n  protection_disabled_until: $until"
			. "\n  filters_update_interval: $hours\n  safe_fs_patterns:\n    - " . ShieldText::yaml($this->filterDir . '/*')
			. "\n  parental_enabled: " . self::bool($d['enable_parental']) . "\n  safebrowsing_enabled: " . self::bool($d['safebrowsing_enabled'])
			. "\n  safe_search:\n    enabled: " . self::bool($d['enable_safesearch']) . $this->safeSearch('    ')
			. "\n  blocking_mode: " . ShieldText::yaml($d['blocking_mode']) . "\n  blocking_ipv4: " . ShieldText::yaml($d['blocking_ipv4'])
			. "\n  blocking_ipv6: " . ShieldText::yaml($d['blocking_ipv6']) . "\n  rewrites:" . $this->rewrites()
			. "\n  blocked_services:\n    schedule:\n" . $this->schedule($d['services_schedule_enable'], $d['services_schedule_tz'], $d['services_schedule_days'], '      ')
			. "\n    ids:" . self::seq($d['blocked_services'], '      ')
			. "\nfilters:" . $this->feeds('block') . "\nwhitelist_filters:" . $this->feeds('allow')
			. "\nuser_rules:" . self::seq($this->userRules(), '  ')
			. "\ndhcp:\n  enabled: false\n\nclients:\n  runtime_sources:\n    whois: true\n    arp: true\n    rdns: true\n    dhcp: true\n    hosts: true\n  persistent:" . $this->clients()
			. "\n\nquerylog:\n  enabled: " . self::bool($d['querylog_enabled']) . "\n  file_enabled: " . self::bool($d['querylog_enabled'])
			. "\n  interval: {$d['querylog_retention']}h\n  size_memory: 1000\n  anonymize_client_ip: " . self::bool($d['anonymize_client_ip'])
			. "\n  ignored:" . self::seq($ignored, '    ')
			. "\n\nstatistics:\n  enabled: true\n  interval: 24h\n  ignored:\n    - " . ShieldText::yaml('||' . self::PROBE . '^')
			. "\n\nschema_version: 34\n";
		return $yaml;
	}
}
