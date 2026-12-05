<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use RuntimeException;

/**
 * The Squid configuration and its list files, generated from the settings. Pure: nothing is read from the System and nothing is
 * written, so every directive is testable. Transparent listeners bind to loopback; the firewall hook redirects to them.
 */
final readonly class Renderer {
	/** Files that hold secrets or key material: root-owned, readable by the proxy account only. */
	public const array PRIVATE_FILES = ['freesense.conf', 'inspection-ca.key', 'local-users', 'radius.conf', 'ldap-bind-password'];
	/** Files that exist only while the setting that needs them is on; they are removed otherwise. */
	public const array OPTIONAL_FILES = ['inspection-ca.pem', 'inspection-ca.key', 'local-users', 'radius.conf', 'ldap-bind-password'];
	public const string LOG_FILE = '/var/log/squid/access.log';
	public const string SSL_DB = '/var/squid/ssl_db';
	/** Destinations never inspected, filtered or scanned when a client reaches them transparently: local and private space. */
	private const array PRIVATE = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'];
	/** Sites that pin certificates or must keep working: always spliced, never inspected. */
	public const array SPLICE = ['.apple.com', '.icloud.com', '.microsoftonline.com', '.windowsupdate.com', '.mozilla.org',
		'.googleapis.com', '.gstatic.com', '.letsencrypt.org', '.digicert.com', '.globalsign.com'];
	private const array BANDWIDTH = ['low_latency' => 1048576, 'balanced' => 5242880, 'bulk' => 20971520];

	/** @param list<string> $feedDomains the compiled threat feed */
	public function __construct(private array $settings, private Context $context, private array $feedDomains = [], private bool $rawConfirmed = false) {}

	/** @return list<string> what the configuration leaves out: raw content nobody has confirmed */
	public function issues(): array {
		return !$this->rawConfirmed && Raw::items($this->settings) !== [] ? [Raw::NOTICE] : [];
	}

	private function modes(): array {
		return $this->settings['listener_modes'];
	}

	public function inspects(): bool {
		return in_array($this->settings['tls_mode'], ['selective', 'full'], true);
	}

	/** @return list<string> the `http_port` and `https_port` lines, in order */
	public function listeners(string $directory): array {
		$s = $this->settings;
		$listeners = [];
		if (in_array('explicit', $this->modes(), true)) {
			foreach ($s['interfaces'] as $role) {
				foreach ($this->context->roles[$role]['addresses'] ?? [] as $address) {
					$listeners[] = 'http_port ' . self::socket($address, (int)$s['port']) . ' name=wg_explicit_' . count($listeners);
				}
			}
		}
		if (in_array('intercept_http', $this->modes(), true)) {
			$listeners[] = 'http_port 127.0.0.1:' . Spec::HTTP_INTERCEPT . ' intercept name=wg_http4';
			$listeners[] = 'http_port [::1]:' . Spec::HTTP_INTERCEPT . ' intercept name=wg_http6';
		}
		if (in_array('intercept_https', $this->modes(), true)) {
			$tls = ' intercept ssl-bump cert=' . $directory . '/inspection-ca.pem key=' . $directory . '/inspection-ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB';
			$listeners[] = 'https_port 127.0.0.1:' . Spec::HTTPS_INTERCEPT . $tls . ' name=wg_https4';
			$listeners[] = 'https_port [::1]:' . Spec::HTTPS_INTERCEPT . $tls . ' name=wg_https6';
		}
		return array_values(array_unique($listeners));
	}

	private static function socket(string $address, int $port): string {
		return (str_contains($address, ':') ? '[' . $address . ']' : $address) . ':' . $port;
	}

	private function intercepts(): bool {
		return array_intersect($this->modes(), ['intercept_http', 'intercept_https']) !== [];
	}

	/** The identity directives and the `proxy_auth` ACL name, or null without a login. @return array{0:list<string>,1:string}|null */
	private function authentication(string $directory): ?array {
		$s = $this->settings;
		if ($s['auth_mode'] === 'none') {
			return null;
		}
		$ttl = 'auth_param basic credentialsttl ' . max(1, (int)$s['auth_ttl']) . ' minutes';
		$realm = 'auth_param basic realm "' . str_replace(['"', "\r", "\n"], '', $s['auth_realm']) . '"';
		$helper = '/usr/local/libexec/squid/';
		switch ($s['auth_mode']) {
			case 'local':
				$lines = ['auth_param basic program ' . $helper . 'basic_ncsa_auth ' . Rules::quote($directory . '/local-users'), $realm, $ttl];
				break;
			case 'ldap':
				$server = $this->context->servers[$s['auth_server']] ?? throw new RuntimeException('The LDAP server is unavailable.');
				$secure = str_contains(strtoupper($server->text('ldap_urltype')), 'SSL');
				$command = $helper . 'basic_ldap_auth -P -R -b ' . Rules::quote($server->text('ldap_basedn')) . ' -D ' . Rules::quote($server->text('ldap_binddn'));
				if ($server->text('ldap_bindpw') !== '') {
					$command .= ' -W ' . Rules::quote($directory . '/ldap-bind-password');
				}
				$command .= ' -f ' . Rules::quote('(' . ($server->text('ldap_attr_user') ?: 'uid') . '=%s)');
				if (str_contains(strtoupper($server->text('ldap_urltype')), 'STARTTLS')) {
					$command .= ' -Z';
				}
				$host = str_contains($server->host(), ':') ? '[' . $server->host() . ']' : $server->host();
				$command .= ($secure ? ' -H ldaps://' : ' -H ldap://') . $host . ':' . $server->number('ldap_port', $secure ? 636 : 389);
				$lines = ['auth_param basic program ' . $command, $realm, $ttl];
				break;
			case 'radius':
				$lines = ['auth_param basic program ' . $helper . 'basic_radius_auth -f ' . Rules::quote($directory . '/radius.conf'), $realm, $ttl];
				break;
			default:
				$lines = ['auth_param negotiate program ' . $helper . 'negotiate_kerberos_auth -s ' . Rules::quote($s['kerberos_principal']) . ' -k ' . Rules::quote($s['kerberos_keytab']),
					'auth_param negotiate keep_alive on'];
		}
		return [$lines, 'acl authenticated proxy_auth REQUIRED'];
	}

	/** The `squid.conf` the service runs; `$directory` is where the list files are installed. */
	public function config(string $directory): string {
		$s = $this->settings;
		$listeners = $this->listeners($directory);
		if ($listeners === []) {
			$listeners[] = 'http_port 127.0.0.1:' . (int)$s['port'];
		}
		$path = static fn(string $name): string => $directory . '/' . $name;
		$identity = $s['log_anonymize'] === 'on' ? '- -' : '%>a %un';
		$lines = ['# Generated by FreeSense Web Gateway. Manual changes are overwritten.', 'visible_hostname freesense-web-gateway',
			'pid_filename /var/run/squid/squid.pid', 'coredump_dir /var/squid/cache', 'cache_mem ' . (int)$s['memory_cache_mb'] . ' MB',
			'maximum_object_size ' . (int)$s['max_object_mb'] . ' MB', 'cache_log /var/log/squid/cache.log',
			'logformat freesense %ts.%03tu %6tr ' . $identity . ' %Ss/%03>Hs %<st %rm %ru %ssl::>sni %ssl::bump_mode',
			'access_log ' . ($s['access_log'] === 'on' ? 'daemon:' . self::LOG_FILE . ' freesense' : 'none'), '', ...$listeners, '',
			'acl local_clients src "' . $path('clients.acl') . '"',
			'acl wg_exempt_src src "' . $path('exempt-sources.acl') . '"',
			'acl wg_exempt_dst dst "' . $path('exempt-destinations.acl') . '"',
			'acl always_allowed dstdomain "' . $path('allow-domains.acl') . '"',
			'acl blocked_destinations dstdomain "' . $path('block-domains.acl') . '"',
			'acl blocked_urls url_regex -i "' . $path('block-regex.acl') . '"',
			'acl blocked_agents browser -i "' . $path('block-agents.acl') . '"',
			'acl blocked_mime rep_mime_type -i "' . $path('block-mime.acl') . '"',
			'acl inspect_sites ssl::server_name "' . $path('inspect-domains.acl') . '"',
			'acl splice_sites ssl::server_name "' . $path('splice-domains.acl') . '"',
			'acl SSL_ports port 443 563', 'acl Safe_ports port 80 443 563 70 210 1025-65535', 'acl CONNECT method CONNECT',
			'acl step1 at_step SslBump1', 'acl step2 at_step SslBump2'];
		$intercepted = $this->intercepts();
		if ($intercepted) {
			$names = array_map(static fn(string $line): string => preg_match('/ name=(\S+)/', $line, $m) === 1 ? $m[1] : '',
				array_filter($listeners, static fn(string $line): bool => str_contains($line, ' intercept')));
			$lines[] = 'acl wg_intercepted myportname ' . implode(' ', array_filter($names));
		}
		array_push($lines, 'http_access deny !Safe_ports', 'http_access deny CONNECT !SSL_ports', 'http_access deny !local_clients');
		if ($intercepted) {
			// A client that was redirected never chose the proxy: its exempt sources and local or private destinations pass untouched.
			array_push($lines, 'http_access allow wg_intercepted wg_exempt_src', 'http_access allow wg_intercepted wg_exempt_dst');
		}
		$auth = $this->authentication($directory);
		if ($auth !== null) {
			array_push($lines, ...$auth[0]);
			array_push($lines, $auth[1], 'http_access deny !authenticated');
		}
		array_push($lines, 'http_access allow always_allowed', 'http_access deny blocked_destinations', 'http_access deny blocked_urls', 'http_access deny blocked_agents');
		foreach (Rules::lines($s['schedules']) as $schedule) {
			[$name, $days, $time] = explode('|', $schedule, 3);
			array_push($lines, 'acl schedule_' . $name . ' time ' . $days . ' ' . $time, 'http_access deny schedule_' . $name);
		}
		array_push($lines, $s['policy_mode'] === 'allowlist' ? 'http_access deny local_clients' : 'http_access allow local_clients', 'http_access deny all',
			'http_reply_access deny blocked_mime', 'http_reply_access allow all');
		if ((int)$s['max_upload_mb'] > 0) {
			$lines[] = 'request_body_max_size ' . (int)$s['max_upload_mb'] . ' MB local_clients';
		}
		if ((int)$s['max_download_mb'] > 0) {
			$lines[] = 'reply_body_max_size ' . (int)$s['max_download_mb'] . ' MB local_clients';
		}
		if ($this->inspects()) {
			array_push($lines, '', 'sslcrtd_program /usr/local/libexec/squid/security_file_certgen -s ' . self::SSL_DB . ' -M 16MB', 'sslcrtd_children 16 startup=4 idle=2',
				'tls_outgoing_options cafile=/etc/ssl/cert.pem options=NO_SSLv3', 'ssl_bump peek step1');
			if ($intercepted) {
				array_push($lines, 'ssl_bump splice wg_intercepted wg_exempt_src', 'ssl_bump splice wg_intercepted wg_exempt_dst');
			}
			$lines[] = 'ssl_bump splice splice_sites';
			array_push($lines, ...($s['tls_mode'] === 'selective' ? ['ssl_bump bump inspect_sites', 'ssl_bump splice all'] : ['ssl_bump bump all']));
		}
		$lines[] = '';
		if ($intercepted) {
			array_push($lines, 'cache deny wg_intercepted wg_exempt_src', 'cache deny wg_intercepted wg_exempt_dst');
		}
		if ($s['cache_profile'] !== 'disabled') {
			$storage = $s['cache_profile'] === 'metadata' ? 'rock' : 'ufs';
			$lines[] = 'cache_dir ' . $storage . ' /var/squid/cache ' . (int)$s['cache_size_mb'] . ($storage === 'ufs' ? ' 16 256' : ' max-size=32768');
		} else {
			$lines[] = 'cache deny all';
		}
		if ($s['privacy_headers'] === 'on') {
			array_push($lines, 'forwarded_for delete', 'via off', 'request_header_access X-Forwarded-For deny all');
		}
		if ($s['log_anonymize'] === 'on') {
			$lines[] = 'strip_query_terms on';
		}
		if ($s['upstream_enable'] === 'on') {
			$peer = 'cache_peer ' . $s['upstream_host'] . ' parent ' . (int)$s['upstream_port'] . ' 0 no-query default';
			if ($s['upstream_user'] !== '') {
				$peer .= ' login=' . rawurlencode($s['upstream_user']) . ':' . rawurlencode($s['upstream_password']);
			}
			array_push($lines, $peer, $s['upstream_never_direct'] === 'on' ? 'never_direct allow all' : 'prefer_direct off');
		}
		if ($s['bandwidth_profile'] !== 'unlimited') {
			$rate = self::BANDWIDTH[$s['bandwidth_profile']] ?? self::BANDWIDTH['bulk'];
			array_push($lines, 'delay_pools 1', 'delay_class 1 2', 'delay_parameters 1 ' . ($rate * 4) . '/' . $rate . ' ' . $rate . '/' . intdiv($rate, 4), 'delay_access 1 allow local_clients');
		}
		if ($s['icap_enable'] === 'on' || $s['local_av_enable'] === 'on') {
			$local = $s['local_av_enable'] === 'on';
			$bypass = ($local ? $s['av_failure'] : $s['icap_failure']) === 'closed' ? '0' : '1';
			// squidclamav needs the client address and rejects requests without it.
			array_push($lines, 'icap_enable on', 'icap_send_client_ip on');
			$services = ['freesense_request' => ['reqmod_precache', $local ? 'icap://127.0.0.1:1344/squidclamav' : $s['icap_req_url']],
				'freesense_response' => ['respmod_precache', $local ? 'icap://127.0.0.1:1344/squidclamav' : $s['icap_resp_url']]];
			foreach ($services as $name => [$point, $url]) {
				if ($url === '') {
					continue;
				}
				$lines[] = 'icap_service ' . $name . ' ' . $point . ' ' . $url . ' bypass=' . $bypass;
				if ($intercepted) {
					array_push($lines, 'adaptation_access ' . $name . ' deny wg_intercepted wg_exempt_src', 'adaptation_access ' . $name . ' deny wg_intercepted wg_exempt_dst');
				}
				$lines[] = 'adaptation_access ' . $name . ' allow local_clients';
			}
		}
		if ($s['youtube_restrict'] === 'on') {
			$lines[] = 'request_header_add YouTube-Restrict Strict all';
		}
		$custom = trim($s['custom_options']);
		if ($custom !== '' && $this->rawConfirmed) {
			array_push($lines, '', '# Validated expert directives', $custom);
		}
		array_push($lines, '', 'refresh_pattern ^ftp: 1440 20% 10080', 'refresh_pattern -i (/cgi-bin/|\?) 0 0% 0', 'refresh_pattern . 0 20% 4320');
		return implode("\n", $lines) . "\n";
	}

	/** @return array<string,string> file name => contents of everything the service reads, including `freesense.conf` */
	public function files(string $directory): array {
		$s = $this->settings;
		$list = static fn(array $items): string => implode("\n", $items) . "\n";
		$clients = [...$this->context->networks($s['interfaces']), ...Rules::lines($s['additional_client_networks'])];
		$files = [
			'clients.acl' => $list(array_values(array_unique($clients))),
			'exempt-sources.acl' => $list(Rules::lines($s['exempt_sources'])),
			'exempt-destinations.acl' => $list(array_values(array_unique([...self::PRIVATE, ...$this->context->networks(array_keys($this->context->roles)),
				...Rules::lines($s['exempt_destinations'])]))),
			'allow-domains.acl' => $list(Rules::lines($s['allowed_domains'])),
			'block-domains.acl' => $list([...Rules::lines($s['blocked_domains']), ...$this->feedDomains]),
			'block-regex.acl' => $list(Rules::lines($s['blocked_regex'])),
			'block-agents.acl' => $list(Rules::lines($s['blocked_user_agents'])),
			'block-mime.acl' => $list(Rules::lines($s['blocked_mime_types'])),
			'inspect-domains.acl' => $list(Rules::lines($s['inspect_domains'])),
			'splice-domains.acl' => $list(array_values(array_unique([...self::SPLICE, ...Rules::lines($s['splice_domains'])]))),
		];
		if ($s['auth_mode'] === 'local') {
			$files['local-users'] = implode("\n", array_map(static fn(string $name, string $hash): string => preg_replace('/[^A-Za-z0-9_.@-]/', '', $name) . ':' . $hash,
				array_keys($this->context->users), $this->context->users)) . "\n";
		}
		if (in_array($s['auth_mode'], ['ldap', 'radius'], true)) {
			$server = $this->context->servers[$s['auth_server']] ?? throw new RuntimeException('The authentication server is unavailable.');
			if ($s['auth_mode'] === 'radius') {
				$port = $server->number('radius_auth_port', 1812);
				$files['radius.conf'] = 'server ' . $server->host() . ($port === 1812 ? '' : ':' . $port) . "\nsecret " . $server->text('radius_secret') . "\n";
			} elseif ($server->text('ldap_bindpw') !== '') {
				$files['ldap-bind-password'] = $server->text('ldap_bindpw') . "\n";
			}
		}
		if ($this->inspects()) {
			$ca = $this->context->ca($s['caref']) ?? throw new RuntimeException('The inspection certificate authority is unavailable.');
			$files['inspection-ca.pem'] = $ca['crt'];
			$files['inspection-ca.key'] = $ca['prv'];
		}
		$files['freesense.conf'] = $this->config($directory);
		return $files;
	}

	/** The explicit-proxy PAC file; `$host` is the address the client used to reach the firewall. */
	public static function pac(array $settings, Context $context, string $host): string {
		$host = str_starts_with($host, '[') ? (string)preg_replace('/\A\[([^]]+)\](?::\d+)?\z/', '$1', $host) : (string)preg_replace('/:\d+\z/', '', $host);
		if (!Rules::host($host) || str_contains($host, '/')) {
			$host = '';
			foreach ($settings['interfaces'] ?: array_keys($context->roles) as $role) {
				$host = $context->roles[$role]['addresses'][0] ?? '';
				if ($host !== '') {
					break;
				}
			}
		}
		if ($host === '') {
			throw new RuntimeException('No client interface has an address to put in the PAC file.');
		}
		$proxy = addslashes((str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . (int)$settings['port']);
		return <<<PAC
// Generated by FreeSense Web Gateway.
function FindProxyForURL(url, host) {
	if (isPlainHostName(host) || shExpMatch(host, "localhost") ||
	    isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") ||
	    isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0") ||
	    isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0") ||
	    isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0")) {
		return "DIRECT";
	}
	return "PROXY {$proxy}";
}

PAC;
	}

	/** One listener line as the status table shows it: type, address and its flags (`intercept`, `ssl-bump`). */
	public static function describe(string $listener): array {
		$parts = preg_split('/\s+/', trim($listener)) ?: [];
		$kind = (string)array_shift($parts);
		$address = (string)array_shift($parts);
		$flags = array_values(array_filter($parts, static fn(string $part): bool => !str_contains($part, '=')));
		return ['type' => $kind === 'https_port' ? 'https' : 'http', 'address' => $address, 'flags' => $flags];
	}

}
