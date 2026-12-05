<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

/**
 * Every Web Gateway setting in one table: the element name and default of the pinned Development 1.2 package
 * (`installedpackages/webgateway`, schema 2), its type, limits and the page that edits it. Manifests, validation,
 * storage, rendering and the browser page all read this table.
 *
 * Types: b checkbox (stored `on`), n number, e choice, t one line of text, x text area (stored base64), l list (stored as
 * comma separated text), r reference to an object of the System (`ca`, `authserver`), s secret.
 * A field without a page is stored but has no control: see the capability notes for why.
 */
final class Spec {
	public const string SECTION = 'webgateway';
	public const string SCHEMA = '2';
	/** The fixed local ports of the transparent listeners: the firewall hook declares them (the 1.2 ports were settings). */
	public const int HTTP_INTERCEPT = 3129;
	public const int HTTPS_INTERCEPT = 3130;
	public const array PAGES = ['listeners', 'tls', 'policies', 'identity', 'threat', 'feeds', 'cache'];
	public const array MODES = ['explicit', 'intercept_http', 'intercept_https'];

	private static function f(?string $page, string $type, string $label, mixed $default, array $more = []): array {
		return ['page' => $page, 'type' => $type, 'label' => $label, 'default' => $default] + $more;
	}

	private static function b(?string $page, string $label, string $default = ''): array { return self::f($page, 'b', $label, $default); }
	private static function n(?string $page, string $label, int $default, int $min, int $max): array {
		return self::f($page, 'n', $label, (string)$default, ['min' => $min, 'max' => $max]);
	}
	private static function e(?string $page, string $label, string $default, array $choices): array { return self::f($page, 'e', $label, $default, ['choices' => $choices]); }
	private static function t(?string $page, string $label, string $default = '', int $max = 253, string $rule = ''): array {
		return self::f($page, 't', $label, $default, ['max' => $max, 'rule' => $rule]);
	}
	private static function x(?string $page, string $label, string $rule, int $max = 65536): array { return self::f($page, 'x', $label, '', ['rule' => $rule, 'max' => $max]); }
	private static function l(?string $page, string $label, string $kind, array $default): array { return self::f($page, 'l', $label, $default, ['kind' => $kind]); }
	private static function r(?string $page, string $label, string $kind): array { return self::f($page, 'r', $label, '', ['kind' => $kind]); }

	/** @return array<string,array<string,mixed>> element name => definition, in the stored order of the pinned package */
	public static function fields(): array {
		static $fields = null;
		return $fields ??= [
			'enable' => self::b('listeners', 'Enable'),
			'interfaces' => self::l('listeners', 'Client interfaces', 'roles', []),
			'listener_modes' => self::l('listeners', 'Listener modes', 'modes', ['explicit']),
			'port' => self::n('listeners', 'Explicit proxy port', 3128, 1, 65535),
			'http_intercept_port' => self::n(null, 'Transparent HTTP port', self::HTTP_INTERCEPT, 1, 65535),
			'https_intercept_port' => self::n(null, 'Transparent HTTPS port', self::HTTPS_INTERCEPT, 1, 65535),
			'quic_policy' => self::e(null, 'HTTP/3 and QUIC', 'allow', ['allow', 'block']),
			'failure_policy' => self::e('listeners', 'Proxy failure', 'open', ['open', 'closed']),
			'tls_mode' => self::e('tls', 'Mode', 'tunnel', ['tunnel', 'selective', 'full']),
			'tls_ack' => self::b('tls', 'Acknowledgement'),
			'caref' => self::r('tls', 'Signing CA', 'ca'),
			'inspect_domains' => self::x('tls', 'Inspect in selective mode', 'domains'),
			'splice_domains' => self::x('tls', 'Always splice', 'domains'),
			'policy_mode' => self::e('policies', 'Policy mode', 'standard', ['standard', 'allowlist']),
			'allowed_domains' => self::x('policies', 'Always allowed', 'domains'),
			'blocked_domains' => self::x('policies', 'Blocked', 'domains'),
			'blocked_regex' => self::x('policies', 'Blocked URL expressions', 'lines'),
			'blocked_user_agents' => self::x('policies', 'Blocked user agents', 'lines'),
			'blocked_mime_types' => self::x('policies', 'Blocked response types', 'lines'),
			'schedules' => self::x('policies', 'Blocked schedules', 'schedules'),
			'max_upload_mb' => self::n('policies', 'Maximum upload', 0, 0, 102400),
			'max_download_mb' => self::n('policies', 'Maximum download', 0, 0, 102400),
			'youtube_restrict' => self::b('policies', 'YouTube'),
			'auth_mode' => self::e('identity', 'Provider', 'none', ['none', 'local', 'ldap', 'radius', 'kerberos']),
			'auth_server' => self::r('identity', 'Server', 'authserver'),
			'auth_realm' => self::t('identity', 'Realm', 'FreeSense Web Gateway', 128, 'realm'),
			'auth_ttl' => self::n('identity', 'Credential TTL', 60, 1, 1440),
			'kerberos_principal' => self::t('identity', 'Service principal', '', 253, 'principal'),
			'kerberos_keytab' => self::t('identity', 'Keytab path', '/usr/local/etc/squid/freesense.keytab', 253, 'path'),
			'cache_profile' => self::e('cache', 'Profile', 'disabled', ['disabled', 'metadata', 'downloads']),
			'cache_size_mb' => self::n('cache', 'Disk', 1024, 64, 1048576),
			'memory_cache_mb' => self::n('cache', 'Memory', 128, 16, 65536),
			'max_object_mb' => self::n('cache', 'Maximum object', 64, 1, 10240),
			'bandwidth_profile' => self::e('cache', 'Bandwidth profile', 'unlimited', ['unlimited', 'low_latency', 'balanced', 'bulk']),
			'upstream_enable' => self::b('cache', 'Parent proxy'),
			'upstream_host' => self::t('cache', 'Host', '', 253, 'host'),
			'upstream_port' => self::n('cache', 'Port', 3128, 1, 65535),
			'upstream_user' => self::t('cache', 'Username', '', 128, 'line'),
			'upstream_password' => self::f('cache', 's', 'Password', ''),
			'upstream_never_direct' => self::b('cache', 'Fallback'),
			'privacy_headers' => self::b('cache', 'Forwarding headers', 'on'),
			'access_log' => self::b('cache', 'Access log', 'on'),
			'log_anonymize' => self::b('cache', 'Reports', 'on'),
			'icap_enable' => self::b('threat', 'External ICAP'),
			'icap_req_url' => self::t('threat', 'REQMOD service URL', '', 512, 'line'),
			'icap_resp_url' => self::t('threat', 'RESPMOD service URL', '', 512, 'line'),
			'icap_failure' => self::e('threat', 'If the service fails', 'bypass', ['bypass', 'closed']),
			'local_av_enable' => self::b('threat', 'Scanning'),
			'av_failure' => self::e('threat', 'If the scanner fails', 'closed', ['closed', 'bypass']),
			'av_max_mb' => self::n('threat', 'Maximum scanned object', 100, 1, 4096),
			'feeds_enable' => self::b('feeds', 'Scheduled updates'),
			'feed_urls' => self::x('feeds', 'HTTPS feed URLs', 'urls'),
			'feed_interval' => self::n('feeds', 'Interval', 24, 1, 720),
			'feed_max_mb' => self::n('feeds', 'Maximum download', 50, 1, 1024),
			'feed_max_entries' => self::n('feeds', 'Maximum entries', 1000000, 1, 5000000),
			'ha_sync' => self::b(null, 'HA sync'),
			'additional_client_networks' => self::x('listeners', 'Additional client networks', 'networks'),
			'exempt_sources' => self::x('listeners', 'Source addresses', 'networks'),
			'exempt_destinations' => self::x('listeners', 'Destination addresses', 'networks'),
			'custom_options' => self::x('cache', 'Directives', 'custom', 16384),
		];
	}

	/** @return array<string,mixed> the default value of every setting */
	public static function defaults(): array {
		return array_map(static fn(array $field): mixed => $field['default'], self::fields());
	}

	/** @return array<string,array<string,mixed>> the settings one page edits */
	public static function pageFields(string $page): array {
		return array_filter(self::fields(), static fn(array $field): bool => $field['page'] === $page);
	}
}
