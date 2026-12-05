<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ThreatShield;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The saved Threat Shield configuration: one JSON document in `installedpackages/threatshield`. Keys keep the element names of the
 * Development 1.2 package (`dns_coordination_mode`, `listen_port`, `feeds`, `allowlist` ...); values are native types.
 */
final readonly class ShieldConfig {
	public const int MAX_BYTES = 1048576;
	public const array MODES = ['primary', 'proxy', 'standalone'];
	public const array UPSTREAM_MODES = ['parallel', 'fastest_addr', 'load_balance'];
	public const array BLOCKING_MODES = ['default', 'refused', 'nxdomain', 'null_ip', 'custom_ip'];
	public const array RETENTION = ['6', '24', '168', '720', '2160'];
	public const array FILTERING = ['inherit', 'on', 'off'];
	public const int MAX_CLIENT_IDS = 20;
	public const int MAX_RECORDS = 5000;

	private function __construct(public array $data, public bool $configured) {}

	public static function defaults(): array {
		return [
			'enable' => false, 'dns_coordination_mode' => 'primary', 'listen_port' => 53, 'http_port' => 3000, 'interfaces' => [],
			'upstreams' => "https://dns.quad9.net/dns-query\nhttps://cloudflare-dns.com/dns-query", 'fallback_dns' => "9.9.9.9\n1.1.1.1",
			'bootstrap_dns' => "9.9.9.9\n1.1.1.1", 'upstream_mode' => 'parallel',
			'enable_dnssec' => true, 'enable_safesearch' => false, 'enable_parental' => false, 'safebrowsing_enabled' => true,
			'blocking_mode' => 'default', 'blocking_ipv4' => '', 'blocking_ipv6' => '', 'block_doh_canary' => true, 'block_icloud_private_relay' => true,
			'cache_size' => 4, 'cache_ttl_min' => 0, 'cache_ttl_max' => 0, 'cache_optimistic' => true, 'edns_client_subnet' => false,
			'ratelimit' => 0, 'rate_limit_subnet_len_ipv4' => 24, 'rate_limit_subnet_len_ipv6' => 56, 'rate_limit_whitelist' => '',
			'querylog_enabled' => true, 'querylog_retention' => '2160', 'anonymize_client_ip' => false, 'ignored_domains' => '',
			'feed_update_interval' => 'daily', 'feed_level' => 'normal', 'feeds' => FeedCatalog::defaults(), 'custom_rules' => '',
			'allowlist' => [], 'blocked_services' => [], 'services_schedule_enable' => false, 'services_schedule_tz' => 'Local',
			'services_schedule_days' => [], 'rewrites' => [], 'clients' => [], 'health_test_domain' => 'freesense.org',
		];
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages', 'threatshield'] as $name) {
			$next = XmlFields::child($parent, $name);
			if ($next === null && !$create) return null;
			$parent = $next ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		$text = $section === null ? '' : XmlFields::text($section);
		if ($text === '') return new self(self::defaults(), false);
		return self::fromJson($text);
	}

	public static function fromJson(string $text): self {
		$saved = strlen($text) <= self::MAX_BYTES ? json_decode($text, true, 32) : null;
		if (!is_array($saved) || array_is_list($saved) || array_diff_key($saved, self::defaults())) {
			throw new InvalidArgumentException('Invalid saved Threat Shield configuration.');
		}
		$data = $saved + self::defaults();
		self::check($data, null, null);
		return new self($data, true);
	}

	/** The change of some keys, validated as a whole. `$roles`: the assigned interface roles; `$resolverPort`: the DNS Resolver's own port when it runs. */
	public function with(array $changes, array $roles, ?int $resolverPort = null): self {
		$data = $changes + $this->data;
		self::check($data, $roles, $resolverPort);
		return new self($data, true);
	}

	public function write(DOMDocument $doc): void {
		$json = json_encode($this->data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
		if (strlen($json) > self::MAX_BYTES) throw new InvalidField('feeds', 'The Threat Shield configuration is too large.');
		self::section($doc, true)->textContent = $json;
	}

	public function revision(): string {
		return hash('sha256', json_encode($this->data, JSON_THROW_ON_ERROR));
	}

	public function get(string $key): mixed {
		return $this->data[$key];
	}

	/** @return list<array> the records of a list key, by position. */
	public function records(string $key): array {
		return array_values($this->data[$key]);
	}

	private static function ensure(bool $ok, string $field, string $message): void {
		if (!$ok) throw new InvalidField($field, $message);
	}

	/** @param ?list<string> $roles assigned interface roles; null skips the interface check (loading a saved configuration whose interfaces changed) */
	private static function check(array $d, ?array $roles, ?int $resolverPort): void {
		$intRange = static fn(mixed $v, int $min, int $max): bool => is_int($v) && $v >= $min && $v <= $max;
		$bool = static fn(string ...$keys): bool => array_all($keys, static fn(string $k): bool => is_bool($d[$k]));
		self::ensure($bool('enable', 'enable_dnssec', 'enable_safesearch', 'safebrowsing_enabled', 'block_doh_canary', 'block_icloud_private_relay',
			'cache_optimistic', 'edns_client_subnet', 'querylog_enabled', 'anonymize_client_ip', 'services_schedule_enable'), 'enable', 'Invalid switch.');
		self::ensure(is_bool($d['enable_parental']), 'enable_parental', 'Invalid switch.');
		self::ensure(in_array($d['dns_coordination_mode'], self::MODES, true), 'dns_coordination_mode', 'The DNS mode is invalid.');
		self::ensure($intRange($d['listen_port'], 1, 65535), 'listen_port', 'Enter a DNS port from 1 to 65535.');
		self::ensure($intRange($d['http_port'], 1, 65535), 'http_port', 'Enter a management API port from 1 to 65535.');
		self::ensure($d['http_port'] !== $d['listen_port'], 'http_port', 'The management API port must differ from the DNS port.');
		if ($d['enable'] && $d['dns_coordination_mode'] === 'primary') {
			self::ensure($d['listen_port'] === 53, 'listen_port', 'Primary DNS mode requires Threat Shield to listen on port 53.');
		}
		$mode = $d['dns_coordination_mode'];
		if ($d['enable'] && $resolverPort !== null && $mode !== 'proxy') {
			$ours = $d['listen_port'];
			self::ensure($resolverPort !== $ours, 'dns_coordination_mode', $mode === 'primary'
				? 'Primary DNS mode needs the DNS Resolver on another port. Change its listen port first (for example 5335).'
				: 'Standalone mode needs the DNS Resolver turned off or on another port.');
		}
		self::ensure(is_array($d['interfaces']) && array_is_list($d['interfaces']) && array_all($d['interfaces'], static fn(mixed $r): bool => is_string($r)
			&& ($roles === null || in_array($r, $roles, true))) && count(array_unique($d['interfaces'])) === count($d['interfaces']), 'interfaces',
			'A DNS listener references an unassigned interface.');
		foreach (['upstreams', 'bootstrap_dns', 'fallback_dns', 'rate_limit_whitelist', 'ignored_domains', 'custom_rules', 'blocking_ipv4', 'blocking_ipv6'] as $key) {
			self::ensure(is_string($d[$key]) && strlen($d[$key]) <= 65536 && preg_match('//u', $d[$key]) === 1, $key, 'Enter text.');
		}
		self::ensure(in_array($d['upstream_mode'], self::UPSTREAM_MODES, true), 'upstream_mode', 'Choose a query strategy.');
		$upstreams = ShieldText::lines($d['upstreams']);
		self::ensure($upstreams !== [] && array_all($upstreams, ShieldText::upstream(...)), 'upstreams', 'Enter one valid upstream server per line.');
		foreach (['bootstrap_dns', 'fallback_dns'] as $key) {
			self::ensure(array_all(ShieldText::lines($d[$key]), static fn(string $l): bool => filter_var($l, FILTER_VALIDATE_IP) !== false), $key,
				'Enter one IP address per line.');
		}
		self::ensure(in_array($d['blocking_mode'], self::BLOCKING_MODES, true), 'blocking_mode', 'Choose a blocked answer.');
		if ($d['blocking_mode'] === 'custom_ip') {
			self::ensure(filter_var($d['blocking_ipv4'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false, 'blocking_ipv4', 'A valid custom IPv4 sinkhole address is required.');
		}
		self::ensure($d['blocking_ipv4'] === '' || filter_var($d['blocking_ipv4'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false, 'blocking_ipv4', 'Enter an IPv4 address.');
		self::ensure($d['blocking_ipv6'] === '' || filter_var($d['blocking_ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false, 'blocking_ipv6', 'The custom IPv6 sinkhole address is invalid.');
		self::ensure($intRange($d['cache_size'], 1, 1024), 'cache_size', 'Enter a cache size from 1 to 1024 MB.');
		self::ensure($intRange($d['cache_ttl_min'], 0, 86400), 'cache_ttl_min', 'Enter a minimum TTL from 0 to 86400 seconds.');
		self::ensure($intRange($d['cache_ttl_max'], 0, 604800), 'cache_ttl_max', 'Enter a maximum TTL from 0 to 604800 seconds.');
		self::ensure($d['cache_ttl_max'] === 0 || $d['cache_ttl_max'] >= $d['cache_ttl_min'], 'cache_ttl_max', 'The maximum TTL must not be below the minimum.');
		self::ensure($intRange($d['ratelimit'], 0, 10000), 'ratelimit', 'Enter a rate limit from 0 to 10000 queries per second.');
		self::ensure($intRange($d['rate_limit_subnet_len_ipv4'], 1, 32), 'rate_limit_subnet_len_ipv4', 'Enter a prefix length from 1 to 32.');
		self::ensure($intRange($d['rate_limit_subnet_len_ipv6'], 1, 128), 'rate_limit_subnet_len_ipv6', 'Enter a prefix length from 1 to 128.');
		self::ensure(array_all(ShieldText::items($d['rate_limit_whitelist']), static fn(string $a): bool => filter_var($a, FILTER_VALIDATE_IP) !== false),
			'rate_limit_whitelist', 'Enter one IPv4 or IPv6 address per line.');
		self::ensure(in_array($d['querylog_retention'], self::RETENTION, true), 'querylog_retention', 'The query-log retention period is invalid.');
		self::ensure(array_all(ShieldText::lines($d['ignored_domains']), static fn(string $l): bool => !preg_match('/[\x00-\x1f\s]/', $l) || false), 'ignored_domains',
			'Enter one domain per line.');
		self::ensure(ShieldText::domain((string)$d['health_test_domain']) !== null, 'health_test_domain', 'Enter a domain name.');
		self::ensure(isset(FeedCatalog::INTERVALS[$d['feed_update_interval']]), 'feed_update_interval', 'Choose an update interval.');
		self::ensure(isset(FeedCatalog::LEVELS[$d['feed_level']]), 'feed_level', 'Choose a protection level.');
		self::feeds($d['feeds']);
		self::allowlist($d['allowlist']);
		self::rewrites($d['rewrites']);
		self::ensure(is_array($d['blocked_services']) && array_is_list($d['blocked_services'])
			&& array_all($d['blocked_services'], static fn(mixed $s): bool => is_string($s) && isset(ServiceCatalog::all()[$s])), 'blocked_services',
			'An unsupported blocked-service identifier was submitted.');
		self::schedule($d['services_schedule_enable'], $d['services_schedule_tz'], $d['services_schedule_days'], 'services_schedule_days');
		self::clients($d['clients']);
		self::ensure(strlen($d['custom_rules']) <= 65536, 'custom_rules', 'The custom rules are too long.');
	}

	private static function feeds(mixed $feeds): void {
		self::ensure(is_array($feeds) && array_is_list($feeds) && count($feeds) <= self::MAX_RECORDS, 'feeds', 'Invalid list of DNS lists.');
		$ids = [];
		foreach ($feeds as $feed) {
			self::ensure(is_array($feed) && array_keys($feed) === ['id', 'name', 'url', 'enabled', 'category', 'kind', 'preset']
				&& is_string($feed['id']) && preg_match('/\A[0-9a-f]{8}\z/', $feed['id']) === 1 && !isset($ids[$feed['id']])
				&& is_string($feed['name']) && $feed['name'] !== '' && strlen($feed['name']) <= 120 && is_bool($feed['enabled'])
				&& is_string($feed['category']) && strlen($feed['category']) <= 60 && in_array($feed['kind'], ['block', 'allow'], true)
				&& is_string($feed['preset']) && ($feed['preset'] === '' || isset(FeedCatalog::presets()[$feed['preset']])), 'feeds', 'Invalid DNS list.');
			$ids[$feed['id']] = true;
			self::ensure(self::httpsUrl($feed['url']), 'feeds', 'Every DNS list must use a valid HTTPS URL.');
		}
	}

	public static function httpsUrl(mixed $url): bool {
		if (!is_string($url) || strlen($url) > 2000 || preg_match('/[\x00-\x20\x7f]/', $url) === 1) return false;
		$parts = parse_url($url);
		return is_array($parts) && strtolower($parts['scheme'] ?? '') === 'https' && ($parts['host'] ?? '') !== '' && !isset($parts['user'], $parts['pass'], $parts['fragment']);
	}

	private static function allowlist(mixed $entries): void {
		self::ensure(is_array($entries) && array_is_list($entries) && count($entries) <= self::MAX_RECORDS, 'allowlist', 'Invalid allowlist.');
		$seen = [];
		foreach ($entries as $entry) {
			self::ensure(is_array($entry) && array_keys($entry) === ['domain', 'subdomains', 'enabled', 'comment', 'source', 'added']
				&& is_string($entry['domain']) && ShieldText::domain($entry['domain']) === $entry['domain'] && !isset($seen[$entry['domain']])
				&& is_bool($entry['subdomains']) && is_bool($entry['enabled']) && is_string($entry['comment']) && strlen($entry['comment']) <= 200
				&& in_array($entry['source'], ['manual', 'querylog', 'overview'], true) && is_int($entry['added']) && $entry['added'] >= 0,
				'allowlist', 'Every allowlist entry needs a valid domain name.');
			$seen[$entry['domain']] = true;
		}
	}

	private static function rewrites(mixed $rewrites): void {
		self::ensure(is_array($rewrites) && array_is_list($rewrites) && count($rewrites) <= self::MAX_RECORDS, 'rewrites', 'Invalid rewrites.');
		$seen = [];
		foreach ($rewrites as $rewrite) {
			self::ensure(is_array($rewrite) && array_keys($rewrite) === ['domain', 'answer', 'enabled'] && is_string($rewrite['domain'])
				&& is_string($rewrite['answer']) && is_bool($rewrite['enabled']) && ShieldText::rewriteDomain($rewrite['domain'])
				&& ShieldText::rewriteAnswer($rewrite['answer']), 'rewrites', 'Each DNS rewrite needs a valid domain and an IP address or host name answer.');
			$key = $rewrite['domain'] . "\n" . $rewrite['answer'];
			self::ensure(!isset($seen[$key]), 'rewrites', 'This rewrite already exists.');
			$seen[$key] = true;
		}
	}

	private static function schedule(mixed $enabled, mixed $zone, mixed $days, string $field): void {
		self::ensure(is_bool($enabled) && is_string($zone) && preg_match('#\A(?:Local|[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2})\z#', $zone) === 1
			&& is_array($days) && array_is_list($days) && count($days) <= 7, $field, 'Invalid schedule.');
		$seen = [];
		foreach ($days as $day) {
			self::ensure(is_array($day) && array_keys($day) === ['day', 'start', 'end'] && in_array($day['day'], ShieldText::DAYS, true) && !isset($seen[$day['day']])
				&& is_string($day['start']) && is_string($day['end']) && ShieldText::clock($day['start']) && ShieldText::clock($day['end'], true)
				&& strcmp($day['end'], $day['start']) > 0, $field, 'Each schedule day needs a start time before its end time (HH:MM).');
			$seen[$day['day']] = true;
		}
	}

	private static function clients(mixed $clients): void {
		self::ensure(is_array($clients) && array_is_list($clients) && count($clients) <= self::MAX_RECORDS, 'clients', 'Invalid client profiles.');
		$names = [];
		foreach ($clients as $client) {
			self::ensure(is_array($client) && array_keys($client) === ['name', 'ids', 'filtering', 'blocked_services', 'schedule_enable', 'schedule_tz', 'schedule_days']
				&& is_string($client['name']) && $client['name'] !== '' && strlen($client['name']) <= 80 && preg_match('/[\x00-\x1f\x7f]/', $client['name']) === 0
				&& !isset($names[$client['name']]) && is_array($client['ids']) && array_is_list($client['ids']) && $client['ids'] !== []
				&& count($client['ids']) <= self::MAX_CLIENT_IDS && array_all($client['ids'], static fn(mixed $id): bool => is_string($id) && ShieldText::clientId($id))
				&& in_array($client['filtering'], self::FILTERING, true) && is_array($client['blocked_services']) && array_is_list($client['blocked_services'])
				&& array_all($client['blocked_services'], static fn(mixed $s): bool => is_string($s) && isset(ServiceCatalog::all()[$s])),
				'clients', 'A profile needs a unique name and 1 to 20 client IP addresses, networks or host names.');
			$names[$client['name']] = true;
			self::schedule($client['schedule_enable'], $client['schedule_tz'], $client['schedule_days'], 'clients');
		}
	}
}
