<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/**
 * The HAProxy forms in one place: the stored element names of the pinned Development 1.2 package (`installedpackages/haproxy`), field
 * types and limits, labels and the page layout. Storage, validation, rendering, the manifests and the browser page all read this table.
 *
 * Field types: b checkbox (stored `yes`), f flag (stored as an empty element), t single-line text, n digits, e choice, x text area
 * (stored base64), r reference to a named object (kind: backend, frontend, file, cert, ca, crl, interface), rows repeated records
 * (stored as `<container><item>..</item></container>`). A field named differently in the browser than in the stored layout carries `xml`.
 * A rows field with `map` stores its parameter columns `p1..p3` under the 1.2 names `<id><field>`.
 */
final class Spec {
	private static function b(string $label, ?string $xml = null): array { return ['type' => 'b', 'label' => $label] + ($xml === null ? [] : ['xml' => $xml]); }
	private static function f(string $label): array { return ['type' => 'f', 'label' => $label]; }
	private static function t(string $label, string $rule = 'line', int $max = 256, ?string $xml = null): array {
		return ['type' => 't', 'label' => $label, 'rule' => $rule, 'max' => $max] + ($xml === null ? [] : ['xml' => $xml]);
	}
	private static function n(string $label, int $min = 0, int $top = 4294967295): array { return ['type' => 'n', 'label' => $label, 'min' => $min, 'top' => $top]; }
	private static function e(string $label, array $choices, ?string $default = null): array {
		return ['type' => 'e', 'label' => $label, 'choices' => $choices, 'default' => $default ?? (string)array_key_first($choices)];
	}
	private static function r(string $label, string $kind): array { return ['type' => 'r', 'label' => $label, 'kind' => $kind]; }
	private static function x(string $label, bool $single = false, int $max = 65536): array { return ['type' => 'x', 'label' => $label, 'max' => $max] + ($single ? ['single' => true] : []); }
	private static function rows(string $label, string $container, array $fields, ?string $map = null, int $max = 100): array {
		return ['type' => 'rows', 'label' => $label, 'container' => $container, 'fields' => $fields, 'max' => $max] + ($map === null ? [] : ['map' => $map]);
	}

	private static function aclRows(string $container): array {
		return self::rows('Access Control lists', $container, ['name' => self::t('Name', 'name', 64), 'expression' => self::e('Expression', Catalog::aclLabels(), 'host_matches'),
			'casesensitive' => self::b('CS'), 'not' => self::b('Not'), 'value' => self::t('Value', 'line', 1024), 'p1' => self::t('Parameter', 'line', 256)], 'acl', 100);
	}

	private static function actionRows(string $scope): array {
		return self::rows('Actions', 'a_actionitems', ['action' => self::e('Action', Catalog::actionLabels($scope), 'custom'), 'acl' => self::t('Condition acl names', 'line', 256),
			'p1' => self::t('Parameter 1', 'line', 1024), 'p2' => self::t('Parameter 2', 'line', 1024), 'p3' => self::t('Parameter 3', 'line', 1024)], 'action', 100);
	}

	private static function errorRows(string $container): array {
		return self::rows('Error files', $container, ['errorcode' => self::t('errorcode(s)', 'errorcodes', 64), 'errorfile' => self::r('Error Page', 'file')], null, 20);
	}

	/** @return array<string,array<string,mixed>> */
	public static function forms(): array {
		static $forms = null;
		if ($forms !== null) {
			return $forms;
		}
		$level = ['' => ''] + Catalog::levels();
		$global = [
			'enable' => self::f('Enable HAProxy'), 'maxconn' => self::n('Maximum connections', 1, 4294967295), 'nbthread' => self::n('Number of threads to start per process', 1, 4096),
			'terminate_on_reload' => self::f('Reload behaviour'), 'hard_stop_after' => self::t('Reload stop behaviour', 'time', 32),
			'localstatsport' => self::n('Internal stats port', 1, 65535), 'localstats_refreshtime' => self::n('Internal stats refresh rate', 0, 86400),
			'localstats_sticktable_refreshtime' => self::n('Sticktable page refresh rate', 0, 86400),
			'remotesyslog' => self::t('Remote syslog host', 'line', 256), 'logfacility' => self::e('Syslog facility', array_combine(Catalog::facilities(), Catalog::facilities()), 'local0'),
			'loglevel' => self::e('Syslog level', Catalog::levels(), 'info'), 'log_send_hostname' => self::t('Log hostname', 'name', 255, 'log-send-hostname'),
			'dns_resolvers' => self::rows('DNS servers', 'dns_resolvers', ['name' => self::t('Name', 'name', 64), 'server' => self::t('DNSserver', 'line', 255), 'port' => self::n('DNSport', 1, 65535)], null, 20),
			'resolver_retries' => self::n('Retries', 0, 1000), 'resolver_timeoutretry' => self::t('Retry timeout', 'time', 32), 'resolver_holdvalid' => self::t('Interval', 'time', 32),
			'email_mailers' => self::rows('Mailer servers', 'email_mailers', ['name' => self::t('Name', 'name', 64), 'mailserver' => self::t('Mailserver', 'line', 255),
				'mailserverport' => self::n('Mailserverport', 1, 65535)], null, 20),
			'email_level' => self::e('Mail level', ['' => 'Dont log'] + Catalog::levels(), ''), 'email_myhostname' => self::t('Mail myhostname', 'name', 255),
			'email_from' => self::t('Mail from', 'line', 255), 'email_to' => self::t('Mail to', 'line', 255),
			'sslcompatibilitymode' => self::e('SSL/TLS Compatibility Mode', Catalog::sslModes(), 'auto'), 'ssldefaultdhparam' => self::n('Max SSL Diffie-Hellman size', 256, 102400),
			'advanced' => self::x('Custom options'),
		];
		$frontend = [
			'name' => self::t('Name', 'name', 64), 'descr' => self::t('Description', 'line', 256), 'status' => self::e('Status', ['active' => 'Active', 'disabled' => 'Disabled'], 'active'),
			'secondary' => self::b('Shared Frontend'), 'primary_frontend' => self::r('Primary frontend', 'frontend'),
			'a_extaddr' => self::rows('External address', 'a_extaddr', ['extaddr' => self::r('Listen address', 'interface'), 'extaddr_custom' => self::t('Custom address', 'line', 255),
				'extaddr_port' => self::t('Port', 'ports', 255), 'extaddr_ssl' => self::b('SSL Offloading'), 'extaddr_advanced' => self::t('Advanced', 'line', 512)], null, 50),
			'max_connections' => self::n('Max connections', 1, 4294967295), 'type' => self::e('Type', Catalog::frontendTypes(), 'http'),
			'ha_acls' => self::aclRows('ha_acls'), 'a_actionitems' => self::actionRows('frontend'), 'backend_serverpool' => self::r('Default Backend', 'backend'),
			'socket_stats' => self::b('Separate sockets', 'socket-stats'),
			'dontlognull' => self::b("Don't log null"), 'dontlog_normal' => self::b("Don't log normal", 'dontlog-normal'),
			'log_separate_errors' => self::b('Raise level for errors', 'log-separate-errors'), 'log_detailed' => self::b('Detailed logging', 'log-detailed'),
			'a_errorfiles' => self::errorRows('a_errorfiles'),
			'client_timeout' => self::n('Client timeout', 1, 4294967295), 'forwardfor' => self::b('Use "forwardfor" option'),
			'httpclose' => self::e('Use "httpclose" option', array_map(static fn(array $c): string => $c['name'], Catalog::closeTypes()), 'http-keep-alive'),
			'advanced_bind' => self::t('Bind pass thru', 'line', 1024), 'advanced' => self::x('Advanced pass thru'),
			'ssloffload' => self::b('Use Offloading'), 'sslsnifilter' => self::t('SNI Filter', 'line', 1024), 'ssloffloadcert' => self::r('Certificate', 'cert'),
			'ssloffloadacl' => self::b('Add ACL for certificate CommonName'), 'ssloffloadacl_an' => self::b('Add ACL for certificate Subject Alternative Names'),
			'sslocsp' => self::b('OCSP'),
			'ha_certificates' => self::rows('Additional certificates', 'ha_certificates', ['ssl_certificate' => self::r('Certificates', 'cert')], null, 50),
			'ssloffloadacladditional' => self::b('Add ACL for additional certificate CommonName'),
			'ssloffloadacladditional_an' => self::b('Add ACL for additional certificate Subject Alternative Names'),
			'dcertadv' => self::t('Advanced ssl options', 'line', 1024), 'ssl_crtlist_advanced' => self::t('Advanced certificate specific ssl options', 'line', 1024),
			'sslclientcert_none' => self::b('Without client cert', 'sslclientcert-none'), 'sslclientcert_invalid' => self::b('Allow invalid cert', 'sslclientcert-invalid'),
			'clientcert_ca' => self::rows('Client verification CA certificates', 'clientcert_ca', ['cert_ca' => self::r('Certificates authorities', 'ca')], null, 20),
			'clientcert_crl' => self::rows('Client verification CRL', 'clientcert_crl', ['cert_crl' => self::r('Certificate revocation lists', 'crl')], null, 20),
		];
		$server = ['status' => self::e('Mode', array_map(static fn(array $m): string => $m['name'], Catalog::serverModes()), 'active'), 'name' => self::t('Name', 'name', 64),
			'forwardto' => self::r('Forwardto', 'frontend'), 'address' => self::t('Address', 'line', 255), 'port' => self::n('Port', 1, 65535),
			'ssl' => self::b('Encrypt(SSL)'), 'checkssl' => self::b('SSL checks'), 'weight' => self::n('Weight', 0, 256),
			'sslserververify' => self::b('Check certificate'), 'verifyhost' => self::t('Certificate check CN', 'line', 255),
			'ssl_server_ca' => ['xml' => 'ssl-server-ca'] + self::r('CA', 'ca'), 'ssl_server_crl' => ['xml' => 'ssl-server-crl'] + self::r('CRL', 'crl'),
			'ssl_server_clientcert' => ['xml' => 'ssl-server-clientcert'] + self::r('Client certificate', 'cert'),
			'cookie' => self::t('Cookie', 'line', 64), 'maxconn' => self::n('Max conn', 1, 4294967295), 'advanced' => self::t('Advanced', 'line', 512),
			'istemplate' => self::n('DNS template count', 1, 65535)];
		$backend = [
			'name' => self::t('Name', 'name', 64), 'ha_servers' => self::rows('Server list', 'ha_servers', $server, null, 200),
			'balance' => self::e('Balance', Catalog::balance(), ''), 'balance_urilen' => self::n('Len (optional)', 1, 65535), 'balance_uridepth' => self::n('Depth (optional)', 1, 65535),
			'balance_uriwhole' => self::b('Allow using whole URI including url parameters behind a question mark.'),
			'a_acl' => self::aclRows('a_acl'), 'a_actionitems' => self::actionRows('backend'),
			'connection_timeout' => self::n('Connection timeout', 1, 4294967295), 'server_timeout' => self::n('Server timeout', 1, 4294967295), 'retries' => self::n('Retries', 0, 1000),
			'check_type' => self::e('Health check method', array_map(static fn(array $c): string => $c['name'], Catalog::checks()), 'HTTP'),
			'checkinter' => self::n('Check frequency', 1, 4294967295), 'log_health_checks' => self::b('Log checks', 'log-health-checks'),
			'httpcheck_method' => self::e('Http check method', array_combine(Catalog::httpCheckMethods(), Catalog::httpCheckMethods()), 'OPTIONS'),
			'monitor_uri' => self::t('Url used by http check requests.', 'line', 1024), 'monitor_httpversion' => self::t('Http check version', 'line', 1024),
			'monitor_username' => self::t('Check with Username', 'line', 128), 'monitor_domain' => self::t('Domain', 'line', 255), 'monitor_agentport' => self::n('Agentport', 1, 65535),
			'agent_check' => self::b('Use agent checks'), 'agent_port' => self::n('Agent port', 1, 65535), 'agent_inter' => self::n('Agent interval', 1, 4294967295),
			'persist_cookie_enabled' => self::b('Cookie Enabled'), 'persist_cookie_name' => self::t('Cookie Name', 'token', 128),
			'persist_cookie_mode' => self::e('Cookie Mode', array_map(static fn(array $c): string => $c['name'], Catalog::cookieModes()), 'passive'),
			'persist_cookie_cachable' => self::b('Cookie Cachable'), 'persist_cookie_postonly' => self::b('postonly'), 'persist_cookie_httponly' => self::b('httponly'),
			'persist_cookie_secure' => self::b('secure'), 'haproxy_cookie_maxidle' => self::t('MaxIdle', 'time', 32), 'haproxy_cookie_maxlife' => self::t('MaxLife', 'time', 32),
			'haproxy_cookie_domains' => self::t('Cookie domains', 'line', 512), 'haproxy_cookie_dynamic_cookie_key' => self::t('Cookie dynamic key', 'token', 256),
			'persist_sticky_type' => self::e('Stick tables', array_map(static fn(array $c): string => $c['name'], Catalog::stickyTypes()), 'none'),
			'persist_stick_cookiename' => self::t('Stick cookie name', 'token', 128), 'persist_stick_length' => self::n('Stick cookie length', 1, 65535),
			'persist_stick_expire' => self::t('Stick-table expire', 'time', 32), 'persist_stick_tablesize' => self::t('Stick-table size', 'size', 32),
			'email_level' => self::e('Mail level', ['' => 'Default level from global', 'dontlog' => 'Dont log'] + Catalog::levels(), ''), 'email_to' => self::t('Mail to', 'line', 255),
			'stats_enabled' => self::b('Stats Enabled'), 'stats_uri' => self::t('Stats Uri', 'line', 256), 'stats_scope' => self::t('Stats Scope', 'line', 512),
			'stats_realm' => self::t('Stats Realm', 'line', 128), 'stats_username' => self::t('Stats Username', 'statsuser', 128), 'stats_password' => self::t('Stats Password', 'statspass', 128),
			'stats_admin' => self::b('Stats Admin'), 'stats_node' => self::t('Stats Nodename', 'statsnode', 64), 'stats_desc' => self::t('Stats Description', 'line', 256),
			'stats_refresh' => self::t('Stats Refresh', 'time', 32),
			'errorfiles' => self::errorRows('errorfiles'),
			'strict_transport_security' => self::n('HSTS Strict-Transport-Security', 1, 1000000000), 'cookie_attribute_secure' => self::b('Cookie protection'),
			'advanced' => self::x('Per server pass thru', true), 'advanced_backend' => self::x('Backend pass thru'),
			'transparent_clientip' => self::b('Use Client-IP to connect to backend servers.'),
		];
		$forms = [
			'global' => ['page' => 'haproxy', 'kind' => 'record', 'title' => 'Settings', 'tab' => 'Settings', 'fields' => $global, 'sections' => [
				['General settings', ['enable', 'maxconn', 'nbthread', 'terminate_on_reload', 'hard_stop_after']],
				["Stats tab, 'internal' stats port", ['localstatsport', 'localstats_refreshtime', 'localstats_sticktable_refreshtime']],
				['Logging', ['remotesyslog', 'logfacility', 'loglevel', 'log_send_hostname']],
				['Global DNS resolvers for haproxy', ['dns_resolvers', 'resolver_retries', 'resolver_timeoutretry', 'resolver_holdvalid']],
				['Global email notifications', ['email_mailers', 'email_level', 'email_myhostname', 'email_from', 'email_to']],
				['Tuning', ['sslcompatibilitymode', 'ssldefaultdhparam']], ['Global Advanced pass thru', ['advanced']]]],
			'frontends' => ['page' => 'haproxy-frontends', 'kind' => 'list', 'item' => 'Frontend', 'key' => 'name', 'title' => 'Frontends', 'tab' => 'Frontend', 'path' => 'ha_backends',
				'fields' => $frontend, 'columns' => ['name' => 'Name', 'descr' => 'Description', 'type' => 'Type', 'backend_serverpool' => 'Backend'], 'sections' => [
				['Edit HAProxy Frontend', ['name', 'descr', 'status', 'secondary', 'primary_frontend', 'a_extaddr', 'max_connections', 'type']],
				['Default backend, access control lists and actions', ['ha_acls', 'a_actionitems', 'backend_serverpool']],
				['Stats options', ['socket_stats']], ['Logging options', ['dontlognull', 'dontlog_normal', 'log_separate_errors', 'log_detailed']],
				['Error files', ['a_errorfiles']], ['Advanced settings', ['client_timeout', 'forwardfor', 'httpclose', 'advanced_bind', 'advanced']],
				['SSL Offloading', ['ssloffload', 'sslsnifilter', 'ssloffloadcert', 'ssloffloadacl', 'ssloffloadacl_an', 'sslocsp', 'ha_certificates', 'ssloffloadacladditional',
					'ssloffloadacladditional_an', 'dcertadv', 'ssl_crtlist_advanced']],
				['SSL Offloading - client certificates', ['sslclientcert_none', 'sslclientcert_invalid', 'clientcert_ca', 'clientcert_crl']]]],
			'backends' => ['page' => 'haproxy-backends', 'kind' => 'list', 'item' => 'Backend', 'key' => 'name', 'title' => 'Backends', 'tab' => 'Backend', 'path' => 'ha_pools',
				'fields' => $backend, 'columns' => ['name' => 'Name', 'check_type' => 'Check'], 'sections' => [
				['Edit HAProxy Backend server pool', ['name', 'ha_servers']],
				['Loadbalancing options (when multiple servers are defined)', ['balance', 'balance_urilen', 'balance_uridepth', 'balance_uriwhole']],
				['Access control lists and actions', ['a_acl', 'a_actionitems']], ['Timeout / retry settings', ['connection_timeout', 'server_timeout', 'retries']],
				['Health checking', ['check_type', 'checkinter', 'log_health_checks', 'httpcheck_method', 'monitor_uri', 'monitor_httpversion', 'monitor_username', 'monitor_domain', 'monitor_agentport']],
				['Agent checks', ['agent_check', 'agent_port', 'agent_inter']],
				['Cookie persistence', ['persist_cookie_enabled', 'persist_cookie_name', 'persist_cookie_mode', 'persist_cookie_cachable', 'persist_cookie_postonly', 'persist_cookie_httponly',
					'persist_cookie_secure', 'haproxy_cookie_maxidle', 'haproxy_cookie_maxlife', 'haproxy_cookie_domains', 'haproxy_cookie_dynamic_cookie_key']],
				['Stick-table persistence', ['persist_sticky_type', 'persist_stick_cookiename', 'persist_stick_length', 'persist_stick_expire', 'persist_stick_tablesize']],
				['Email notifications', ['email_level', 'email_to']],
				['Statistics', ['stats_enabled', 'stats_uri', 'stats_scope', 'stats_realm', 'stats_username', 'stats_password', 'stats_admin', 'stats_node', 'stats_desc', 'stats_refresh']],
				['Error files', ['errorfiles']], ['HSTS / Cookie protection', ['strict_transport_security', 'cookie_attribute_secure']],
				['Advanced settings', ['advanced', 'advanced_backend', 'transparent_clientip']]]],
			'files' => ['page' => 'haproxy-files', 'kind' => 'list', 'item' => 'File', 'key' => 'name', 'title' => 'Files', 'tab' => 'Files', 'path' => 'files',
				'fields' => ['name' => self::t('Name', 'filename', 64), 'type' => self::e('Type', Catalog::fileTypes(), ''), 'content' => self::x('content', false, 262144)],
				'columns' => ['name' => 'Name', 'type' => 'Type'], 'sections' => [['Files', ['name', 'type', 'content']]]],
		];
		return $forms;
	}

	/** @return array<string,array<string,mixed>> the forms of one page, in order */
	public static function pageForms(string $page): array {
		return array_filter(self::forms(), static fn(array $form): bool => $form['page'] === $page);
	}

	/** The stored element name of a field. */
	public static function xml(string $name, array $field): string {
		return $field['xml'] ?? $name;
	}

	/** @return array<string,array{0:string,1:string}> page id => [title, path] */
	public static function pages(): array {
		return ['haproxy' => ['HAProxy Settings', '/services/haproxy'], 'haproxy-frontends' => ['HAProxy Frontends', '/services/haproxy/frontends'],
			'haproxy-backends' => ['HAProxy Backends', '/services/haproxy/backends'], 'haproxy-files' => ['HAProxy Files', '/services/haproxy/files'],
			'haproxy-templates' => ['HAProxy Templates', '/services/haproxy/templates'], 'haproxy-stats' => ['HAProxy Stats', '/status/haproxy']];
	}
}
