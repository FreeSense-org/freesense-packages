<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

/**
 * The fixed vocabularies of the pinned Development 1.2 HAProxy package: ACL expressions, actions, health checks, cookie and stick-table
 * modes, close modes, log levels. An id is what the saved configuration holds; `syntax` is the haproxy.cfg text the renderer builds.
 */
final class Catalog {
	/** @return array<string,string> frontend type => label */
	public static function frontendTypes(): array {
		return ['http' => 'http / https(offloading)', 'https' => 'ssl / https(TCP mode)', 'tcp' => 'tcp'];
	}

	/**
	 * ACL expressions. mode: the frontend type it applies to ('' for all), case: offers the case-sensitive switch, fields: extra values
	 * stored as `<expression><field>` (kind `backend` picks a backend), delay: tcp-request inspect-delay seconds, extra: line added to the
	 * section, cert: needs a client certificate, none: takes no value.
	 *
	 * @return array<string,array<string,mixed>>
	 */
	public static function acls(): array {
		$host = 'http-request set-var(txn.txnhost) hdr(host)';
		$path = 'http-request set-var(txn.txnpath) path';
		$hello = 'tcp-request content accept if { req.ssl_hello_type 1 }';
		$a = [];
		foreach (['starts_with' => ['starts with:', 'beg'], 'ends_with' => ['ends with:', 'end'], 'matches' => ['matches:', 'str'],
			'regex' => ['regex:', 'reg'], 'contains' => ['contains:', 'sub']] as $key => [$label, $match]) {
			$a['host_' . $key] = ['name' => 'Host ' . $label, 'mode' => 'http', 'case' => true, 'syntax' => 'var(txn.txnhost) -m ' . $match . '{casesensitive} %1$s', 'extra' => $host];
		}
		foreach (['starts_with' => ['starts with:', 'beg'], 'ends_with' => ['ends with:', 'end'], 'matches' => ['matches:', 'str'],
			'regex' => ['regex:', 'reg'], 'contains' => ['contains:', 'sub'], 'dir' => ['contains within slashes:', 'dir']] as $key => [$label, $match]) {
			$a['path_' . $key] = ['name' => 'Path ' . $label, 'mode' => 'http', 'case' => true, 'syntax' => 'var(txn.txnpath) -m ' . $match . '{casesensitive} %1$s', 'extra' => $path];
		}
		$a['url_parameter'] = ['name' => 'Url parameter contains:', 'mode' => 'http', 'case' => true, 'syntax' => 'url_param({parameter}){casesensitive} %1$s',
			'fields' => [['parameter', 'Parameter name', 'text']]];
		$a['ssl_c_verify_code'] = ['name' => 'SSL Client certificate verify error result:', 'mode' => 'http', 'syntax' => 'ssl_c_verify %1$s', 'cert' => true];
		$a['ssl_c_verify'] = ['name' => 'SSL Client certificate valid.', 'mode' => 'http', 'syntax' => 'ssl_c_verify 0', 'none' => true, 'cert' => true];
		$a['ssl_c_ca_commonname'] = ['name' => 'SSL Client issued by CA common-name:', 'mode' => 'http', 'syntax' => 'ssl_c_i_dn(CN) %1$s', 'cert' => true];
		$a['source_ip'] = ['name' => 'Source IP matches IP or Alias:', 'mode' => '', 'syntax' => 'src %1$s'];
		$a['backendservercount'] = ['name' => 'Minimum count usable servers:', 'mode' => '', 'syntax' => 'nbsrv({backend}) ge %1$d',
			'fields' => [['backend', 'Backend', 'backend']]];
		$a['traffic_is_http'] = ['name' => 'Traffic is http (no value needed):', 'mode' => 'tcp', 'syntax' => 'req.proto_http', 'delay' => 5,
			'extra' => 'tcp-request content accept if { req.proto_http }'];
		$a['traffic_is_ssl'] = ['name' => 'Traffic is ssl (no value needed):', 'mode' => 'tcp', 'syntax' => 'req.ssl_ver gt 0', 'delay' => 5,
			'extra' => 'tcp-request content accept if { req.ssl_ver gt 0 }'];
		$a['ssl_sni_matches'] = ['name' => 'Server Name Indication TLS extension matches:', 'mode' => 'https', 'case' => true, 'delay' => 5,
			'syntax' => 'req.ssl_sni{casesensitive} %1$s', 'extra' => $hello];
		foreach (['contains' => ['contains:', 'sub'], 'starts_with' => ['starts with:', 'beg'], 'ends_with' => ['ends with:', 'end'], 'regex' => ['regex:', 'reg']] as $key => [$label, $match]) {
			$a['ssl_sni_' . $key] = ['name' => 'Server Name Indication TLS extension ' . $label, 'mode' => 'https', 'case' => true, 'delay' => 5,
				'syntax' => 'req.ssl_sni -m ' . $match . '{casesensitive} %1$s', 'extra' => $hello];
		}
		$a['custom'] = ['name' => 'Custom acl:', 'mode' => '', 'syntax' => '%1$s'];
		return $a;
	}

	/** @return array<string,string> */
	public static function aclLabels(): array {
		return array_map(static fn(array $acl): string => $acl['name'], self::acls());
	}

	/**
	 * Actions. usage: only `frontend` or `backend` lists; fields: [name, label, kind, prefix] stored as `<action><field>`.
	 *
	 * @return array<string,array<string,mixed>>
	 */
	public static function actions(): array {
		$text = static fn(string $name, string $label, string $prefix = ''): array => [$name, $label, 'text', $prefix];
		$header = $text('name', 'Headername');
		$fmt = $text('fmt', 'New logformat value');
		$replace = [$header, $text('find', 'Find regex'), $text('replace', 'Replace by')];
		$a = [
			'use_backend' => ['name' => 'Use Backend', 'syntax' => 'use_backend {backend}', 'usage' => 'frontend', 'fields' => [['backend', 'Backend', 'backend', '']]],
			'use_server' => ['name' => 'Use Server', 'syntax' => 'use-server {server}', 'usage' => 'backend', 'fields' => [$text('server', 'Server')]],
			'custom' => ['name' => 'Custom', 'syntax' => '{customaction}', 'fields' => [$text('customaction', 'Custom action')]],
			'http-request_allow' => ['name' => 'http-request allow', 'mode' => 'http', 'syntax' => 'http-request allow'],
			'http-request_deny' => ['name' => 'http-request deny', 'mode' => 'http', 'syntax' => 'http-request deny {deny_status}', 'fields' => [$text('deny_status', 'Status code', 'deny_status')]],
			'http-request_tarpit' => ['name' => 'http-request tarpit', 'mode' => 'http', 'syntax' => 'http-request tarpit {deny_status}', 'fields' => [$text('deny_status', 'Status code', 'deny_status')]],
			'http-request_auth' => ['name' => 'http-request auth', 'mode' => 'http', 'syntax' => 'http-request auth {realm}', 'fields' => [$text('realm', 'Realm')]],
			'http-request_redirect' => ['name' => 'http-request redirect', 'mode' => 'http', 'syntax' => 'http-request redirect {rule}', 'fields' => [$text('rule', 'Rule')]],
			'http-request_lua' => ['name' => 'http-request lua action', 'mode' => 'http', 'syntax' => 'http-request lua.{lua-function}', 'fields' => [$text('lua-function', 'lua function')]],
			'http-request_use-service' => ['name' => 'http-request lua service', 'mode' => 'http', 'syntax' => 'http-request use-service lua.{lua-function}', 'fields' => [$text('lua-function', 'lua function')]],
			'http-request_add-header' => ['name' => 'http-request header add', 'mode' => 'http', 'syntax' => 'http-request add-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-request_set-header' => ['name' => 'http-request header set', 'mode' => 'http', 'syntax' => 'http-request set-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-request_del-header' => ['name' => 'http-request header delete', 'mode' => 'http', 'syntax' => 'http-request del-header {name}', 'fields' => [$header]],
			'http-request_replace-header' => ['name' => 'http-request header replace', 'mode' => 'http', 'syntax' => 'http-request replace-header {name} {find} {replace}', 'fields' => $replace],
			'http-request_replace-path' => ['name' => 'http-request header replace path', 'mode' => 'http', 'syntax' => 'http-request replace-path {find} {path} {replace}',
				'fields' => [$text('path', 'Path'), $text('find', 'Find regex'), $text('replace', 'Replace by')]],
			'http-request_replace-value' => ['name' => 'http-request header replace value', 'mode' => 'http', 'syntax' => 'http-request replace-value {name} {find} {replace}', 'fields' => $replace],
			'http-request_set-method' => ['name' => 'http-request set method', 'mode' => 'http', 'syntax' => 'http-request set-method {fmt}', 'fields' => [$fmt]],
			'http-request_set-path' => ['name' => 'http-request set path', 'mode' => 'http', 'syntax' => 'http-request set-path {fmt}', 'fields' => [$fmt]],
			'http-request_set-query' => ['name' => 'http-request set query', 'mode' => 'http', 'syntax' => 'http-request set-query {fmt}', 'fields' => [$fmt]],
			'http-request_set-uri' => ['name' => 'http-request set uri', 'mode' => 'http', 'syntax' => 'http-request set-uri {fmt}', 'fields' => [$fmt]],
			'http-response_allow' => ['name' => 'http-response allow', 'mode' => 'http', 'syntax' => 'http-response allow'],
			'http-response_deny' => ['name' => 'http-response deny', 'mode' => 'http', 'syntax' => 'http-response deny'],
			'http-response_lua' => ['name' => 'http-response lua script', 'mode' => 'http', 'syntax' => 'http-response lua.{lua-function}', 'fields' => [$text('lua-function', 'lua function')]],
			'http-response_add-header' => ['name' => 'http-response header add', 'mode' => 'http', 'syntax' => 'http-response add-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-response_set-header' => ['name' => 'http-response header set', 'mode' => 'http', 'syntax' => 'http-response set-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-response_del-header' => ['name' => 'http-response header delete', 'mode' => 'http', 'syntax' => 'http-response del-header {name}', 'fields' => [$header]],
			'http-response_replace-header' => ['name' => 'http-response header replace', 'mode' => 'http', 'syntax' => 'http-response replace-header {name} {find} {replace}', 'fields' => $replace],
			'http-response_replace-value' => ['name' => 'http-response header replace value', 'mode' => 'http', 'syntax' => 'http-response replace-value {name} {find} {replace}', 'fields' => $replace],
			'http-response_set-status' => ['name' => 'http-response set status', 'mode' => 'http', 'syntax' => 'http-response set-status {status} {reason}',
				'fields' => [$text('status', 'Status'), $text('reason', 'Reason', 'reason')]],
			'http-after-response_add-header' => ['name' => 'http-after-response header add', 'mode' => 'http', 'syntax' => ' http-after-response add-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-after-response_set-header' => ['name' => 'http-after-response header set', 'mode' => 'http', 'syntax' => 'http-after-response set-header {name} {fmt}', 'fields' => [$header, $fmt]],
			'http-after-response_del-header' => ['name' => 'http-after-response header delete', 'mode' => 'http', 'syntax' => 'http-after-response del-header {name}', 'fields' => [$header]],
			'http-after-response_replace-header' => ['name' => 'http-after-response header replace', 'mode' => 'http', 'syntax' => 'http-after-response replace-header {name} {find} {replace}', 'fields' => $replace],
			'http-after-response_replace-value' => ['name' => 'http-after-response header replace value', 'mode' => 'http', 'syntax' => 'http-after-response replace-value {name} {find} {replace}', 'fields' => $replace],
			'http-after-response_set-status' => ['name' => 'http-after-response set status', 'mode' => 'http', 'syntax' => ' http-after-response set-status {status} {reason}',
				'fields' => [$text('status', 'Status'), $text('reason', 'Reason', 'reason')]],
			'tcp-request_connection_accept' => ['name' => 'tcp-request connection accept', 'syntax' => 'tcp-request connection accept'],
			'tcp-request_connection_reject' => ['name' => 'tcp-request connection reject', 'syntax' => 'tcp-request connection reject'],
			'tcp-request_content_accept' => ['name' => 'tcp-request content accept', 'syntax' => 'tcp-request content accept'],
			'tcp-request_content_reject' => ['name' => 'tcp-request content reject', 'syntax' => 'tcp-request content reject'],
			'tcp-request_content_lua' => ['name' => 'tcp-request content lua script', 'syntax' => 'tcp-request content lua.{lua-function}', 'fields' => [$text('lua-function', 'lua function')]],
			'tcp-request_content_use-service' => ['name' => 'tcp-request content use-service', 'syntax' => 'tcp-request content use-service lua.{lua-function}', 'fields' => [$text('lua-function', 'lua function')]],
			'tcp-response_content_accept' => ['name' => 'tcp-response content accept', 'syntax' => 'tcp-response content accept'],
			'tcp-response_content_close' => ['name' => 'tcp-response content close', 'syntax' => 'tcp-response content close'],
			'tcp-response_content_reject' => ['name' => 'tcp-response content reject', 'syntax' => 'tcp-response content reject'],
			'tcp-response_content_lua' => ['name' => 'tcp-response content lua script', 'syntax' => 'tcp-response content lua.{lua-function}', 'usage' => 'backend', 'fields' => [$text('lua-function', 'lua function')]],
		];
		foreach ($a as &$action) {
			$action += ['mode' => '', 'usage' => '', 'fields' => []];
			$action['fields'] = array_map(static fn(array $field): array => $field + [3 => ''], $action['fields']);
		}
		return $a;
	}

	/** @param 'frontend'|'backend' $scope @return array<string,string> action id => label for one editor */
	public static function actionLabels(string $scope): array {
		$labels = [];
		foreach (self::actions() as $id => $action) {
			if ($action['usage'] === '' || $action['usage'] === $scope) {
				$labels[$id] = $action['name'];
			}
		}
		return $labels;
	}

	/** @return array<string,array<string,string>> */
	public static function checks(): array {
		return [
			'none' => ['name' => 'none', 'syntax' => '', 'descr' => 'No health checks will be performed.'],
			'Basic' => ['name' => 'Basic', 'syntax' => '', 'descr' => 'Basic socket connection check'],
			'HTTP' => ['name' => 'HTTP', 'syntax' => 'httpchk', 'descr' => 'HTTP protocol to check on the servers health, can also be used for HTTPS servers(requirs checking the SSL box for the servers).'],
			'Agent' => ['name' => 'Agent', 'syntax' => 'lb-agent-chk', 'descr' => 'Use a TCP connection to read an ASCII string of the form 100%,75%,drain,down (others in haproxy manual)', 'deprecated' => '1'],
			'LDAP' => ['name' => 'LDAP', 'syntax' => 'ldap-check', 'descr' => 'Use LDAPv3 health checks for server testing'],
			'MySQL' => ['name' => 'MySQL', 'syntax' => 'mysql-check', 'descr' => 'Use MySQL health checks for server testing'],
			'PostgreSQL' => ['name' => 'PostgreSQL', 'syntax' => 'pgsql-check', 'descr' => 'Use PostgreSQL health checks for server testing'],
			'Redis' => ['name' => 'Redis', 'syntax' => 'redis-check', 'descr' => 'Test that the server correctly talks REDIS protocol.'],
			'SMTP' => ['name' => 'SMTP', 'syntax' => 'smtpchk HELO', 'descr' => 'Use SMTP HELO health checks for server testing'],
			'ESMTP' => ['name' => 'ESMTP', 'syntax' => 'smtpchk EHLO', 'descr' => 'Use ESMTP EHLO health checks for server testing'],
			'SSL' => ['name' => 'SSL', 'syntax' => 'ssl-hello-chk', 'descr' => 'Use SSLv3 client hello health checks for server testing.'],
		];
	}

	/** @return list<string> */
	public static function httpCheckMethods(): array {
		return ['OPTIONS', 'HEAD', 'GET', 'POST', 'PUT', 'DELETE', 'TRACE'];
	}

	/** @return array<string,array<string,string>> */
	public static function closeTypes(): array {
		return [
			'http-keep-alive' => ['name' => 'http-keep-alive (default)', 'descr' => 'By default HAProxy operates in keep-alive mode with regards to persistent connections: for each connection it processes each request and response, and leaves the connection idle on both sides between the end of a response and the start of a new request.'],
			'http-tunnel' => ['name' => 'http-tunnel', 'descr' => 'Option "http-tunnel" disables any HTTP processing past the first request and the first response. Everything which works at the HTTP level, including header parsing/addition, cookie processing or content switching will only work for the first request and will be ignored after the first response.'],
			'httpclose' => ['name' => 'httpclose', 'descr' => 'The "httpclose" option removes any "Connection" header both ways, and adds a "Connection: close" header in each direction. This makes it easier to disable HTTP keep-alive than the previous 4-rules block.'],
			'http-server-close' => ['name' => 'http-server-close', 'descr' => 'Setting "option http-server-close" enables HTTP connection-close mode on the server side while keeping the ability to support HTTP keep-alive and pipelining on the client side. This provides the lowest latency on the client side (slow network) and the fastest session reuse on the server side to save server resources.'],
			'forceclose' => ['name' => 'forceclose', 'descr' => 'Some HTTP servers do not necessarily close the connections when they receive the "Connection: close" set by "option httpclose", and if the client does not close either, then the connection remains open till the timeout expires. This option also enables the parsing of the full request and response, which means the connection to the server can be closed very quickly.'],
		];
	}

	/** @return array<string,array{name:string,sign:string}> */
	public static function serverModes(): array {
		return ['active' => ['name' => 'active', 'sign' => ''], 'backup' => ['name' => 'backup', 'sign' => '*'],
			'disabled' => ['name' => 'disabled', 'sign' => '?'], 'inactive' => ['name' => 'inactive', 'sign' => '-']];
	}

	/** @return array<string,array<string,string>> mode id => name, haproxy syntax and description */
	public static function cookieModes(): array {
		$mode = static fn(string $name, string $syntax, string $descr): array => ['name' => $name, 'syntax' => $syntax, 'descr' => $descr . "\n\n" . $syntax];
		return [
			'passive' => $mode('Passive', 'cookie <cookie name>', 'Cookie is analysed on incoming request to choose server. HAProxy does not perform any insertion update or deletion on the Cookie or Set-Cookie. If the Cookie is not set, then the load-balancing algorithm is applied.'),
			'passive-silent' => $mode('Passive-silent', 'cookie <cookie name> indirect', 'Cookie is analysed on incoming request to choose server. HAProxy does not perform any insertion, update or deletion on the Cookie. Set-Cookie is removed from response if not required. If the Cookie is not set, then HAProxy applies the load-balancing algorithm.'),
			'reset' => $mode('Reset', 'cookie <cookie name> rewrite', 'Cookie is analysed on incoming request to choose server and Set-Cookie value is overwritten in response if present. If the Set-Cookie isn\'t sent by the server, then HAProxy won\'t set it.'),
			'set' => $mode('Insert', 'cookie <cookie name> insert', 'Cookie is analyzed on incoming request to choose server and Set-Cookie value is overwritten if present and set to an unknown value or inserted in response if not present.'),
			'set-silent' => $mode('Insert-silent', 'cookie <cookie name> insert indirect', 'Cookie is analyzed on incoming request to choose server and Set-Cookie value is overwritten if present, inserted in response if needed and removed if a valid Cookie was provided.'),
			'insert-only' => $mode('Insert-preserve', 'cookie <cookie name> preserve insert', 'Cookie is analyzed on incoming request to choose server. Set-Cookie value is set only if the server does not provide one or if the client came without the Cookie.'),
			'insert-only-silent' => $mode('Insert-preserve-silent', 'cookie <cookie name> preserve insert indirect', 'Cookie is analyzed on incoming request to choose server and Set-Cookie value is left untouched if present, inserted in response if needed or removed if not needed.'),
			'session-prefix' => $mode('Session-prefix', 'cookie <cookie name> prefix', 'Cookie is analyzed on incoming request to choose server whose Cookie Name prefix matches. Set Cookie value is prefixed using server line Cookie ID in response. Cookie is modified only between HAProxy and the client only'),
			'passive-session-prefix' => $mode('Passive-session-prefix', 'cookie <cookie name> preserve prefix indirect', 'Cookie is analysed on incoming request to choose server whose Cookie ID prefix matches.'),
		];
	}

	/** @return array<string,array<string,string>> */
	public static function stickyTypes(): array {
		return [
			'none' => ['name' => 'none', 'descr' => 'No stick-table will be used'],
			'stick_sslsessionid' => ['name' => 'Stick on SSL-Session-ID', 'descr' => 'Only used on https frontends. Uses the SSL-Session-ID to persist clients to a server.'],
			'stick_sourceipv4' => ['name' => 'Stick on SourceIP IPv4', 'descr' => 'Stick on the client ip, drawback is that multiple clients behind a natted public ip will be balanced to the same server.'],
			'stick_sourceipv6' => ['name' => 'Stick on SourceIP IPv6', 'descr' => 'Stick on the client ip, drawback is that multiple clients behind a natted public ip will be balanced to the same server.'],
			'stick_cookie_value' => ['name' => 'Stick on existing Cookie value', 'descr' => 'Stick on the value of a session cookie', 'cookie' => 'EXAMPLE: JSESSIONID PHPSESSIONID ASP.NET_SessionId'],
			'stick_rdp_cookie' => ['name' => 'Stick on RDP-cookie', 'descr' => 'Uses a RDP-Cookie send by the mstsc client, note that not all clients send this.', 'cookie' => 'EXAMPLE: msts or mstshash'],
		];
	}

	/** @return array<string,string> error code => meaning (substituted for `{errormsg}` in an error page) */
	public static function errorCodes(): array {
		return ['200' => 'stats or monitoring requests', '400' => 'request invalid or too large', '401' => 'authentication is required to perform the action',
			'403' => 'request is forbidden', '408' => 'timeout before the request is complete', '500' => 'internal error', '502' => 'server response invalid or blocked',
			'503' => 'no server was available to handle the request', '504' => 'timeout before the server responds'];
	}

	/** @return array<string,string> */
	public static function levels(): array {
		return ['emerg' => 'Emergency', 'alert' => 'Alert', 'crit' => 'Critical', 'err' => 'Error', 'warning' => 'Warning', 'notice' => 'Notice',
			'info' => 'Informational', 'debug' => 'Debugging'];
	}

	/** @return list<string> */
	public static function facilities(): array {
		return ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'auth2', 'ftp', 'ntp', 'audit', 'alert', 'cron2',
			'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];
	}

	/** @return array<string,string> */
	public static function fileTypes(): array {
		return ['' => 'Errorfile', 'luascript' => 'Lua script', 'writetodisk' => 'Write to disk'];
	}

	/** @return array<string,string> */
	public static function balance(): array {
		return ['' => 'None', 'roundrobin' => 'Round robin', 'static-rr' => 'Static Round Robin', 'leastconn' => 'Least Connections', 'source' => 'Source',
			'uri' => 'Uri (HTTP backends only)'];
	}

	/** @return array<string,string> */
	public static function sslModes(): array {
		return ['auto' => 'Auto', 'modern' => 'Modern', 'intermediate' => 'Intermediate', 'old' => 'Old'];
	}

	public const string CIPHERSUITES = 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256';
	public const string CIPHERS_INTERMEDIATE = 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384';
	public const string CIPHERS_OLD = self::CIPHERS_INTERMEDIATE . ':DHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA:DES-CBC3-SHA';
}
