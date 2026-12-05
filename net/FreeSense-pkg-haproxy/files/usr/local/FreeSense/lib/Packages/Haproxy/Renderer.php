<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use Closure;

/**
 * Builds haproxy.cfg and the files it refers to from the saved forms. Nothing here touches the system: the result is text, so the same input
 * always gives the same files. The layout follows the configuration the pinned Development 1.2 package generated: one frontend section per
 * primary frontend (shared frontends merged into it), and one backend section per backend and address family it is used for.
 */
final class Renderer {
	private const array BACKEND_MODES = ['https' => 'tcp'];

	/** @var array<string,string> relative file name => content */
	private array $files = [];
	/** @var array<string,string> frontend name => relative name of a certificate file that takes OCSP responses */
	private array $ocsp = [];
	/** @var list<string> */
	private array $issues = [];
	/** @var array{global:array,frontends:list<array>,backends:list<array>,files:list<array>} the stored forms, without unconfirmed raw content */
	private readonly array $data;
	private readonly bool $withheld;
	/** @var array<string,array{name:string,backend:string,frontend:array,ipversion:string}> backend sections to write, in order of first use */
	private array $pending = [];
	private readonly Closure $dns;

	/**
	 * @param array{global:array,frontends:list<array>,backends:list<array>,files:list<array>} $data the stored forms
	 * @param ?Closure(string,string):list<string> $dns addresses of a host name for the record type `A` or `AAAA`
	 */
	public function __construct(array $data, private readonly Context $context, private readonly Material $material, private readonly string $directory,
		?Closure $dns = null, private readonly string $chroot = Paths::CHROOT, private readonly string $socket = Paths::SOCKET, private readonly string $stateFile = Paths::SERVER_STATE,
		bool $rawConfirmed = false) {
		$this->dns = $dns ?? static fn(string $host, string $type): array => [];
		// Raw directives and Lua reach HAProxy, which runs as root, only when a holder of the strong grant confirmed this exact content.
		$this->withheld = !$rawConfirmed && Raw::items($data) !== [];
		if ($this->withheld) {
			$data = Raw::strip($data);
		}
		$this->data = $data;
	}

	// -- small helpers that only look at the stored values ------------------------------------------------------------------------------------

	private static function yes(array $record, string $name): bool {
		return ($record[$name] ?? '') === 'yes';
	}

	private static function rows(array $record, string $name): array {
		return array_values(array_filter($record[$name] ?? [], 'is_array'));
	}

	/** Lines of a text area as written into a section, each indented with a tab. */
	private static function lines(string $text, string $indent = "\t"): string {
		$out = '';
		foreach (explode("\n", $text) as $line) {
			if ($line !== '') {
				$out .= $indent . str_replace("\r", '', $line) . "\n";
			}
		}
		return $out;
	}

	/** Escapes a value for a haproxy configuration word, as haproxy_escapestring did. */
	public static function escape(string $text): string {
		return str_replace('#', '\\#', str_replace(' ', '\\ ', str_replace('\\', '\\\\', $text)));
	}

	public static function escapeAclName(string $name): string {
		return preg_replace_callback('/[^A-Za-z0-9._:-]/', static fn(array $match): string => '_' . dechex(ord($match[0])), $name) ?? $name;
	}

	private function find(array $records, string $name): ?array {
		foreach ($records as $record) {
			if (($record['name'] ?? null) === $name) {
				return $record;
			}
		}
		return null;
	}

	private function backend(string $name): ?array {
		return $name === '' ? null : $this->find($this->data['backends'], $name);
	}

	private function primary(array $frontend): ?array {
		return self::yes($frontend, 'secondary') ? $this->find($this->data['frontends'], (string)($frontend['primary_frontend'] ?? '')) : $frontend;
	}

	private function usesSsl(array $frontend, array $primary): bool {
		$ssl = array_any(self::rows($primary, 'a_extaddr'), static fn(array $row): bool => self::yes($row, 'extaddr_ssl'));
		return ($primary['name'] ?? '') !== ($frontend['name'] ?? '') ? $ssl && self::yes($frontend, 'ssloffload') : $ssl;
	}

	/** Backends reached by name through a use_backend action or the default backend: does any of them connect with the client's address? */
	private function transparent(array $frontend): bool {
		if (self::yes($this->backend((string)($frontend['backend_serverpool'] ?? '')) ?? [], 'transparent_clientip')) {
			return true;
		}
		foreach (self::rows($frontend, 'a_actionitems') as $action) {
			if (($action['action'] ?? '') === 'use_backend' && self::yes($this->backend((string)($action['p1'] ?? '')) ?? [], 'transparent_clientip')) {
				return true;
			}
		}
		return false;
	}

	public function usesTransparentProxying(): bool {
		return array_any($this->data['backends'], static fn(array $backend): bool => self::yes($backend, 'transparent_clientip'));
	}

	private function unixSocketTarget(string $name): bool {
		foreach ($this->data['backends'] as $backend) {
			foreach (self::rows($backend, 'ha_servers') as $server) {
				if (($server['forwardto'] ?? '') === $name) {
					return true;
				}
			}
		}
		return false;
	}

	private function write(string $relative, string $content): string {
		$this->files[$relative] = $content;
		return $this->directory . '/' . $relative;
	}

	/** One entry of a port list to numbers and ranges, aliases and service names resolved. @return list<array{int,int}> */
	private function portRanges(string $text): array {
		$ranges = [];
		foreach ($this->context->expandPorts($text) as $item) {
			$item = trim($item);
			if (preg_match('/\A([0-9]{1,5})[:-]([0-9]{1,5})\z/', $item, $range) === 1) {
				$ranges[] = [(int)$range[1], (int)$range[2]];
				continue;
			}
			if (!Rules::port($item)) {
				$number = @getservbyname($item, 'tcp') ?: (@getservbyname($item, 'udp') ?: ($item === 'http' ? 80 : ($item === 'https' ? 443 : false)));
				if ($number === false) {
					continue;
				}
				$item = (string)$number;
			}
			$ranges[] = [(int)$item, (int)$item];
		}
		return $ranges;
	}

	/** Consecutive ports merged into `a-b` ranges, as group_ports did. @return list<string> */
	private function groupPorts(string $text): array {
		$ranges = $this->portRanges($text);
		usort($ranges, static fn(array $a, array $b): int => $a[0] <=> $b[0]);
		$merged = [];
		foreach ($ranges as [$low, $high]) {
			$last = array_key_last($merged);
			if ($last !== null && $low <= $merged[$last][1] + 1) {
				$merged[$last][1] = max($merged[$last][1], $high);
			} else {
				$merged[] = [$low, $high];
			}
		}
		return array_map(static fn(array $range): string => $range[0] === $range[1] ? (string)$range[0] : $range[0] . '-' . $range[1], $merged);
	}

	/** @return list<array{addr:string,port:string,ssl:bool,advanced:string}> the addresses and ports a frontend listens on */
	private function bindAddresses(array $primary): array {
		$result = [];
		foreach (self::rows($primary, 'a_extaddr') as $row) {
			$choice = (string)($row['extaddr'] ?? '');
			if ($choice !== '' && $choice !== 'custom') {
				$address = $this->context->interfaces[$choice]['ip'] ?? null;
				$addresses = $address === null ? [] : [$address];
			} else {
				$addresses = array_values(array_filter($this->context->expandAddresses((string)($row['extaddr_custom'] ?? '')), Rules::ip(...)));
			}
			foreach ($addresses as $address) {
				foreach ($this->groupPorts((string)($row['extaddr_port'] ?? '')) as $port) {
					$result[] = ['addr' => $address, 'port' => $port, 'ssl' => self::yes($row, 'extaddr_ssl'), 'advanced' => (string)($row['extaddr_advanced'] ?? '')];
				}
			}
		}
		return $result;
	}

	// -- certificates and ACLs ----------------------------------------------------------------------------------------------------------------

	private function certificateAcls(array $frontend): array {
		$acls = [];
		$sources = [];
		if (self::yes($frontend, 'ssloffloadacl')) {
			$sources[] = [(string)($frontend['ssloffloadcert'] ?? ''), false];
		}
		if (self::yes($frontend, 'ssloffloadacl_an')) {
			$sources[] = [(string)($frontend['ssloffloadcert'] ?? ''), true];
		}
		foreach ([['ssloffloadacladditional', false], ['ssloffloadacladditional_an', true]] as [$flag, $alternative]) {
			if (self::yes($frontend, $flag)) {
				foreach (self::rows($frontend, 'ha_certificates') as $row) {
					$sources[] = [(string)($row['ssl_certificate'] ?? ''), $alternative];
				}
			}
		}
		foreach ($sources as [$refid, $alternative]) {
			foreach ($this->material->names($refid, $alternative) as $name) {
				$regex = str_replace('.', '\\.', $name);
				if (str_starts_with($name, '*.')) {
					$regex = '([^\\.]*)' . substr($regex, 1);
				}
				$acls[] = ['name' => '_' . self::escapeAclName($this->material->description($refid)), 'expression' => 'host_regex', 'value' => '^' . $regex . '(:([0-9]){1,5})?$', 'certacl' => true];
			}
		}
		return $acls;
	}

	/** @return list<array<string,mixed>> the ACLs that apply to a frontend, its certificate ACLs last */
	private function frontendAcls(array $frontend, array $primary): array {
		$list = $this->acls(self::rows($frontend, 'ha_acls'), (string)($primary['type'] ?? 'http'));
		return $this->usesSsl($frontend, $primary) ? [...$list, ...$this->certificateAcls($frontend)] : $list;
	}

	/** @return list<array<string,mixed>> */
	private function acls(array $rows, string $type): array {
		$acls = [];
		foreach ($rows as $row) {
			$definition = Catalog::acls()[$row['expression'] ?? ''] ?? null;
			if ($definition !== null && ($definition['mode'] === '' || $definition['mode'] === $type)) {
				$acls[] = $row;
			}
		}
		return $acls;
	}

	/** The `acl` line texts of a list of ACL rows. @return array{lines:array<string,int>,extra:array<string,string>,delay:int,client:array<string,bool>,name:string} */
	private function aclSection(array $acls, string $type, string $ipversion, string $frontendName): array {
		$out = ['lines' => [], 'extra' => [], 'delay' => 0, 'client' => [], 'name' => ''];
		foreach ($acls as $acl) {
			$expression = (string)$acl['expression'];
			$definition = Catalog::acls()[$expression];
			if ($definition['mode'] !== '' && $definition['mode'] !== $type) {
				continue;
			}
			$name = (string)($acl['name'] ?? '');
			if (isset($definition['delay'])) {
				$out['delay'] = (int)$definition['delay'];
			}
			if (isset($definition['extra'])) {
				$out['extra'][$definition['extra']] = $definition['extra'];
			}
			if (!empty($definition['cert'])) {
				$out['client'][$name] = true;
			}
			if (!empty($acl['certacl'])) {
				$name = 'aclcrt_' . $frontendName;
				$out['name'] = $name;
			}
			$value = (string)($acl['value'] ?? '');
			if ($expression === 'source_ip' && isset($this->context->aliases[$value])) {
				$members = array_values(array_filter($this->context->expandAddresses($value), static fn(string $item): bool => Rules::ip($item) || preg_match('~\A[0-9a-fA-F:.]+/[0-9]{1,3}\z~', $item) === 1));
				$path = $this->write('ipalias_' . $value . '.lst', implode("\r\n", $members) . ($members === [] ? '' : "\r\n"));
				$expr = 'src -f ' . $path;
			} else {
				$expr = sprintf($definition['syntax'], $value);
				foreach ($definition['fields'] ?? [] as $index => $field) {
					$parameter = (string)($acl['p' . ($index + 1)] ?? '');
					if ($field[0] === 'backend') {
						$parameter .= '_' . $ipversion;
					}
					$expr = str_replace('{' . $field[0] . '}', $parameter, $expr);
				}
			}
			$expr = str_replace('{casesensitive}', ($acl['casesensitive'] ?? '') === 'yes' ? '' : ' -i', $expr);
			$out['lines']["\tacl\t\t\t" . $name . "\t" . $expr . "\n"] = 1;
		}
		return $out;
	}

	/**
	 * The text of one action row: the syntax with its fields filled in, and the `if` condition made of the named ACLs and the system condition.
	 *
	 * @param list<array<string,mixed>> $acls the ACLs of the section, to find negations
	 * @return array{text:string,parameter:string,condition:string}
	 */
	private function action(array $row, array $acls, array $needsClient, string $systemAcl, string $ipversion): array {
		$id = (string)($row['action'] ?? '');
		$definition = Catalog::actions()[$id] ?? ['syntax' => $id, 'fields' => []];
		$text = $definition['syntax'];
		$parameter = '';
		foreach ($definition['fields'] as $index => $field) {
			$parameter = (string)($row['p' . ($index + 1)] ?? '');
			if ($field[0] === 'backend') {
				$parameter .= '_' . $ipversion;
			}
			if ($parameter !== '' && $field[3] !== '') {
				$parameter = $field[3] . ' ' . $parameter;
			}
			$text = str_replace('{' . $field[0] . '}', $parameter, $text);
		}
		$condition = '';
		$names = (string)($row['acl'] ?? '');
		if ($names !== '' || $systemAcl !== '') {
			$client = '';
			$used = '';
			foreach (explode(' ', $names) as $name) {
				if (isset($needsClient[$name])) {
					$client = ' aclsystem_ssl_c_used';
				}
				$not = '';
				foreach ($acls as $acl) {
					if (($acl['name'] ?? null) === $name && ($acl['not'] ?? '') === 'yes') {
						$not = '!';
					}
				}
				$used .= ' ' . $not . $name;
			}
			$condition = ' if ' . $used . $client . ' ' . $systemAcl;
		}
		return ['text' => $text, 'parameter' => $parameter, 'condition' => $condition];
	}

	// -- sections -------------------------------------------------------------------------------------------------------------------------------

	private function globalSection(): string {
		$global = $this->data['global'];
		$out = "global\n";
		if (isset($global['maxconn'])) {
			$out .= "\tmaxconn\t\t\t" . $global['maxconn'] . "\n";
		}
		if (isset($global['remotesyslog'])) {
			$out .= "\tlog\t\t\t" . $global['remotesyslog'] . "\t" . ($global['logfacility'] ?? 'local0') . "\t" . ($global['loglevel'] ?? 'info') . "\n";
		}
		$out .= "\tstats socket " . $this->socket . " mode 600 level admin  expose-fd listeners\n";
		if (!$this->usesTransparentProxying()) {
			$out .= "\tuid\t\t\t80\n";
		}
		$out .= "\tgid\t\t\t80\n\tnbthread\t\t\t" . ($global['nbthread'] ?? '1') . "\n\thard-stop-after\t\t" . ($global['hard_stop_after'] ?? '15m') . "\n";
		$out .= "\tchroot\t\t\t\t" . $this->chroot . "\n";
		$mode = $global['sslcompatibilitymode'] ?? 'auto';
		$suites = static fn(): string => "\tssl-default-bind-ciphersuites\t" . Catalog::CIPHERSUITES . "\n\tssl-default-server-ciphersuites\t" . Catalog::CIPHERSUITES . "\n";
		if ($mode === 'modern') {
			$out .= $suites() . "\tssl-default-bind-options\tssl-min-ver TLSv1.3 no-tls-tickets\n\tssl-default-server-options\tssl-min-ver TLSv1.3 no-tls-tickets\n";
		} elseif ($mode === 'intermediate' || $mode === 'old') {
			$ciphers = $mode === 'old' ? Catalog::CIPHERS_OLD : Catalog::CIPHERS_INTERMEDIATE;
			$minimum = $mode === 'old' ? 'TLSv1.0' : 'TLSv1.2';
			$out .= $suites() . "\tssl-default-bind-ciphers\t" . $ciphers . "\n\tssl-default-bind-options\tssl-min-ver " . $minimum . " no-tls-tickets\n"
				. "\tssl-default-server-ciphers\t" . $ciphers . "\n\tssl-default-server-options\tssl-min-ver " . $minimum . " no-tls-tickets\n";
		}
		if (isset($global['ssldefaultdhparam'])) {
			$out .= "\ttune.ssl.default-dh-param\t" . $global['ssldefaultdhparam'] . "\n";
		}
		if (isset($global['log_send_hostname'])) {
			$out .= "\tlog-send-hostname\t\t" . $global['log_send_hostname'] . "\n";
		}
		$out .= "\tserver-state-file " . $this->stateFile . "\n";
		foreach ($this->data['files'] as $file) {
			if (($file['type'] ?? '') === 'luascript') {
				$out .= "\tlua-load\t\t" . $this->write('luascript_' . $file['name'], (string)($file['content'] ?? '')) . "\n";
			}
		}
		// The advanced options stay at the end of the section so that more sections can follow them.
		$out .= self::lines((string)($global['advanced'] ?? ''));
		$out .= "\n";
		if (isset($global['localstatsport'])) {
			$out .= "listen HAProxyLocalStats\n\tbind 127.0.0.1:" . $global['localstatsport'] . " name localstats\n\tmode http\n\tstats enable\n";
			if (isset($global['localstats_refreshtime'])) {
				$out .= "\tstats refresh " . $global['localstats_refreshtime'] . "\n";
			}
			$out .= "\tstats admin if TRUE\n\tstats show-legends\n\tstats uri /haproxy/haproxy_stats.php?haproxystats=1\n\ttimeout client 5000\n\ttimeout connect 5000\n\ttimeout server 5000\n\n";
		}
		return $out;
	}

	private function mailersAndResolvers(): string {
		$global = $this->data['global'];
		$out = '';
		$mailers = self::rows($global, 'email_mailers');
		if ($mailers !== []) {
			$out .= "mailers globalmailers\n";
			foreach ($mailers as $mailer) {
				$out .= "\tmailer " . ($mailer['name'] ?? '') . ' ' . ($mailer['mailserver'] ?? '') . ':' . ($mailer['mailserverport'] ?? '') . "\n";
			}
			$out .= "\n";
		}
		$resolvers = self::rows($global, 'dns_resolvers');
		if ($resolvers !== []) {
			$out .= "resolvers globalresolvers\n";
			foreach ($resolvers as $resolver) {
				$out .= "\tnameserver " . ($resolver['name'] ?? '') . ' ' . ($resolver['server'] ?? '') . ':' . ($resolver['port'] ?? '') . "\n";
			}
			$out .= "\tresolve_retries " . ($global['resolver_retries'] ?? '3') . "\n\ttimeout retry " . ($global['resolver_timeoutretry'] ?? '1s') . "\n\ttimeout resolve "
				. ($global['resolver_holdvalid'] ?? '10s') . "\n\n";
		}
		return $out;
	}

	/** The client verification files of a frontend: `ca-file ... verify` and `crl-file` bind options. */
	private function clientVerification(array $frontend): array {
		$ca = '';
		$crl = '';
		$authorities = array_filter(self::rows($frontend, 'clientcert_ca'), static fn(array $row): bool => ($row['cert_ca'] ?? '') !== '');
		if ($authorities !== []) {
			$path = $this->write('clientca_' . $frontend['name'] . '.pem', implode('', array_map(fn(array $row): string => $this->material->certificate((string)$row['cert_ca']), $authorities)));
			$ca = ' ca-file ' . $path . (self::yes($frontend, 'sslclientcert_none') ? ' verify optional' : ' verify required');
		}
		$lists = self::rows($frontend, 'clientcert_crl');
		if ($lists !== []) {
			$path = $this->write('clientcrl_' . $frontend['name'] . '.pem', implode('', array_map(fn(array $row): string => $this->material->revocationList((string)($row['cert_crl'] ?? '')), $lists)));
			$crl = ' crl-file ' . $path;
		}
		return [$ca, $crl];
	}

	/** Writes the certificate files of a frontend. @return array{ssl:string,files:list<string>} */
	private function certificates(array $frontend, string $folder): array {
		$files = [];
		$ssl = '';
		$certificates = self::rows($frontend, 'ha_certificates');
		if (!self::yes($frontend, 'secondary')) {
			$relative = $frontend['name'] . '.pem';
			$ssl = ' ssl';
			$files[] = $this->directory . '/' . $relative;
			$this->certificateFile($frontend, $relative, (string)($frontend['ssloffloadcert'] ?? ''));
		} else {
			$certificates[] = ['ssl_certificate' => $frontend['ssloffloadcert'] ?? ''];
		}
		foreach ($certificates as $row) {
			$relative = $folder . '/' . $frontend['name'] . '_' . ($row['ssl_certificate'] ?? '') . '.pem';
			$files[] = $this->directory . '/' . $relative;
			$this->certificateFile($frontend, $relative, (string)($row['ssl_certificate'] ?? ''));
		}
		return ['ssl' => $ssl, 'files' => $files];
	}

	private function certificateFile(array $frontend, string $relative, string $refid): void {
		$pem = $this->material->fullChain($refid);
		$this->write($relative, $pem);
		if (self::yes($frontend, 'sslocsp') && Material::ocspUrl($pem) !== null) {
			$this->write($relative . '.issuer', $this->material->issuers($refid));
			$this->write($relative . '.ocsp', '');
			$this->ocsp[$relative] = (string)$frontend['name'];
		}
	}

	private function frontendSection(array $bind): string {
		$name = (string)$bind['name'];
		$out = 'frontend ' . $name . (count($bind['config']) > 1 ? '-merged' : '') . "\n";
		[$ca, $crl] = $this->clientVerification($bind);
		$ignore = self::yes($bind, 'sslclientcert_invalid') ? ' crt-ignore-err all' : '';
		$crtList = $this->directory . '/' . $name . '.crt_list';
		$advancedBind = (string)($bind['advanced_bind'] ?? '');
		$sslInfo = ($bind['ssl_info'] ?? '') === '' ? '' : $bind['ssl_info'] . ' crt-list ' . $crtList . $ca . $crl . $ignore;
		$ipv4 = false;
		$ipv6 = false;
		foreach ($this->bindAddresses($bind) as $address) {
			$ssl = $address['ssl'] ? $sslInfo : '';
			$out .= "\tbind\t\t\t" . $address['addr'] . ':' . $address['port'] . ' name ' . $address['addr'] . ':' . $address['port'] . ' ' . $ssl . ' ' . $advancedBind . ' ' . $address['advanced'] . "\n";
			$ipv4 = $ipv4 || Rules::ipv4($address['addr']);
			$ipv6 = $ipv6 || Rules::ipv6($address['addr']);
		}
		$list = '';
		foreach ($bind['config'] as $frontend) {
			[$frontendCa, $frontendCrl] = $this->clientVerification($frontend);
			$options = (($frontend['ssl_crtlist_advanced'] ?? '') === '' ? '' : ' ' . $frontend['ssl_crtlist_advanced']) . $frontendCa . $frontendCrl;
			foreach ($frontend['crtfiles'] as $file) {
				$list .= $file . ' [' . $options . '] ' . ($frontend['sslsnifilter'] ?? '') . "\r\n";
			}
		}
		$this->write($name . '.crt_list', $list);
		if ($this->unixSocketTarget($name)) {
			$out .= "\tbind " . $this->chroot . '/' . $name . '.socket name unixsocket uid 80 accept-proxy ' . $sslInfo . ' ' . $advancedBind . "\n";
		}
		$type = self::BACKEND_MODES[$bind['type'] ?? 'http'] ?? ($bind['type'] ?? 'http');
		$out .= "\tmode\t\t\t" . $type . "\n\tlog\t\t\tglobal\n";
		foreach (['socket_stats' => 'socket-stats', 'dontlognull' => 'dontlognull', 'dontlog_normal' => 'dontlog-normal', 'log_separate_errors' => 'log-separate-errors'] as $field => $option) {
			if (self::yes($bind, $field)) {
				$out .= "\toption\t\t\t" . $option . "\n";
			}
		}
		if (self::yes($bind, 'log_detailed')) {
			$out .= "\toption\t\t\t" . ($type === 'http' ? 'httplog' : 'tcplog') . "\n";
		}
		if ($type === 'http') {
			if (($bind['httpclose'] ?? '') !== '' && $bind['httpclose'] !== 'none') {
				$out .= "\toption\t\t\t" . $bind['httpclose'] . "\n";
			}
			if (self::yes($bind, 'forwardfor')) {
				$out .= "\toption\t\t\tforwardfor\n\tacl https ssl_fc\n\thttp-request set-header\t\tX-Forwarded-Proto http if !https\n\thttp-request set-header\t\tX-Forwarded-Proto https if https\n";
			}
		}
		if (isset($bind['max_connections'])) {
			$out .= "\tmaxconn\t\t\t" . $bind['max_connections'] . "\n";
		}
		$out .= "\ttimeout client\t\t" . ($bind['client_timeout'] ?? '30000') . "\n";
		$out .= $this->errorFiles(self::rows($bind, 'a_errorfiles'), $name);
		$out .= self::lines((string)($bind['advanced'] ?? ''));
		return $out . $this->frontendRules($bind, $ipv4, $ipv6) . "\n";
	}

	/** Writes the error files of a section and returns their `errorfile` lines. */
	private function errorFiles(array $rows, string $section): string {
		$out = '';
		$files = [];
		foreach ($this->data['files'] as $file) {
			$files[$file['name'] ?? ''] = $file;
		}
		foreach ($rows as $row) {
			$file = (string)($row['errorfile'] ?? '');
			foreach (explode(',', (string)($row['errorcode'] ?? '')) as $code) {
				$content = str_replace(['{errormsg}', '{errorcode}'], [Catalog::errorCodes()[$code] ?? '', $code], (string)(($files[$file] ?? [])['content'] ?? ''));
				$path = $this->write('errorfile_' . $section . '_' . $code . '_' . $file, $content);
				$out .= "\terrorfile\t\t\t" . $code . ' ' . $path . "\n";
			}
		}
		return $out;
	}

	/** The ACLs, actions and backend selection of every frontend merged into one section. */
	private function frontendRules(array $bind, bool $ipv4, bool $ipv6): string {
		$name = (string)$bind['name'];
		$type = (string)($bind['type'] ?? 'http');
		$acls = [];
		$actions = '';
		$useBackends = '';
		$defaults = '';
		$extra = [];
		$delay = 0;
		$client = [];
		$transparent = array_any($bind['config'], fn(array $frontend): bool => $this->transparent($frontend));
		if ($transparent && $ipv4 && $ipv6) {
			$acls["\tacl\t\t\tsrc_is_ipv4\tsrc 0.0.0.0/0\n"] = 1;
		}
		foreach ($bind['config'] as $frontend) {
			$frontendAcls = $this->frontendAcls($frontend, $bind);
			$items = self::rows($frontend, 'a_actionitems');
			if (($frontend['backend_serverpool'] ?? '') !== '') {
				$items[] = ['action' => 'use_backend', 'p1' => $frontend['backend_serverpool']];
			}
			$variants = ['ipvANY' => [' ', '']];
			if ($this->transparent($frontend)) {
				$variants = $ipv4 && $ipv6 ? ['ipv4' => [' src_is_ipv4 ', '_ipv4'], 'ipv6' => [' !src_is_ipv4 ', '_ipv6']] : ($ipv6 ? ['ipv6' => [' ', '']] : ['ipv4' => [' ', '']]);
			}
			foreach ($variants as $ipversion => [$condition]) {
				$section = $this->aclSection($frontendAcls, $type, $ipversion, (string)$frontend['name']);
				$delay = $section['delay'] > 0 ? $section['delay'] : $delay;
				$client += $section['client'];
				$acls += $section['lines'];
				$extra += $section['extra'];
				$systemAcl = trim($section['name'] . $condition);
				foreach ($items as $item) {
					if (($item['action'] ?? '') === 'use_backend') {
						$this->pending[($item['p1'] ?? '') . '_' . $ipversion] ??= ['name' => ($item['p1'] ?? '') . '_' . $ipversion, 'backend' => (string)($item['p1'] ?? ''),
							'frontend' => $bind, 'ipversion' => $ipversion];
					}
					$action = $this->action($item, $frontendAcls, $client, $systemAcl, $ipversion);
					$line = "\t" . $action['text'] . ' ' . $action['condition'] . "\n";
					if (($item['action'] ?? '') === 'use_backend') {
						if ($action['condition'] === '') {
							$defaults .= "\tdefault_backend " . $action['parameter'] . "\n";
						} elseif (($item['acl'] ?? '') !== '') {
							$useBackends .= $line;
						} else {
							$defaults .= $line;
						}
					} else {
						$actions .= $line;
					}
				}
			}
		}
		$out = $delay > 0 ? "\ttcp-request inspect-delay\t" . $delay . "s\n" : '';
		$out .= $client !== [] ? "\tacl\t\t\taclsystem_ssl_c_used\tssl_c_used\n" : '';
		return $out . implode('', array_keys($acls)) . implode('', array_map(static fn(string $line): string => "\t" . $line . "\n", $extra)) . $actions . $useBackends . $defaults;
	}

	/** @param array{name:string,backend:string,frontend:array,ipversion:string} $pending */
	private function backendSection(array $pending, array $pool): string {
		$global = $this->data['global'];
		$name = $pending['name'];
		$ipversion = $pending['ipversion'];
		$type = (string)($pending['frontend']['type'] ?? 'http');
		$mode = self::BACKEND_MODES[$type] ?? $type;
		$offset = $ipversion === 'ipv4' ? 10000 : ($ipversion === 'ipv6' ? 20000 : 0);
		$out = 'backend ' . $name . "\n\tmode\t\t\t" . $mode . "\n";
		if (ctype_digit((string)($pool['id'] ?? ''))) {
			$out .= "\tid\t\t\t" . ((int)$pool['id'] + $offset) . "\n";
		}
		$out .= "\tlog\t\t\tglobal\n";
		$serverOptions = '';
		if (self::rows($global, 'email_mailers') !== []) {
			$level = ($pool['email_level'] ?? '') === '' ? (string)($global['email_level'] ?? '') : $pool['email_level'];
			$out .= "\t# use mailers\n\t# level  " . $level . " \n";
			if ($level !== '' && $level !== 'dontlog') {
				$to = ($pool['email_to'] ?? '') === '' ? (string)($global['email_to'] ?? '') : $pool['email_to'];
				$out .= "\temail-alert mailers\t\t\tglobalmailers\n\temail-alert level\t\t\t" . $level . "\n\temail-alert from\t\t\t" . ($global['email_from'] ?? '') . "\n\temail-alert to\t\t\t" . $to . "\n";
				if (isset($global['email_myhostname'])) {
					$out .= "\temail-alert myhostname\t\t\t" . $global['email_myhostname'] . "\n";
				}
			}
		}
		$resolvers = self::rows($global, 'dns_resolvers') !== [];
		if ($resolvers) {
			$serverOptions .= ' resolvers globalresolvers' . ($ipversion === 'ipv4' || $ipversion === 'ipv6' ? ' resolve-prefer ' . $ipversion : '');
		}
		if (self::yes($pool, 'log_health_checks')) {
			$out .= "\toption\t\t\tlog-health-checks\n";
		}
		if ($type === 'http') {
			$out .= $this->httpBackendOptions($pool, $name);
		}
		$out .= $this->stickiness($pool, $type);
		$checkType = (string)($pool['check_type'] ?? '');
		$optionCheck = '';
		$checkPort = '';
		if ($checkType !== 'none') {
			$optionCheck = Catalog::checks()[$checkType]['syntax'] ?? '';
			if ($checkType === 'MySQL' || $checkType === 'PostgreSQL') {
				$optionCheck .= ' user ' . ($pool['monitor_username'] ?? '');
			}
			if ($checkType === 'SMTP' || $checkType === 'ESMTP') {
				$optionCheck .= ' ' . ($pool['monitor_domain'] ?? '');
			}
			if ($checkType === 'Agent') {
				$checkPort = ' port ' . ($pool['monitor_agentport'] ?? '');
			}
			if ($checkType === 'HTTP') {
				$send = "\thttp-check\t\tsend meth " . ($pool['httpcheck_method'] ?? 'OPTIONS');
				$send .= isset($pool['monitor_uri']) ? ' uri ' . $pool['monitor_uri'] : '';
				$send .= isset($pool['monitor_httpversion']) ? ' ver ' . $pool['monitor_httpversion'] : '';
				$out .= $send . "\n";
				$optionCheck = 'httpchk';
			}
		}
		if (($pool['balance'] ?? '') !== '') {
			$parameters = '';
			if ($pool['balance'] === 'uri') {
				$parameters .= isset($pool['balance_urilen']) ? ' len ' . $pool['balance_urilen'] : '';
				$parameters .= isset($pool['balance_uridepth']) ? ' depth ' . $pool['balance_uridepth'] : '';
				$parameters .= self::yes($pool, 'balance_uriwhole') ? ' whole' : '';
			}
			$out .= "\tbalance\t\t\t" . $pool['balance'] . $parameters . "\n";
		}
		$out .= "\ttimeout connect\t\t" . ($pool['connection_timeout'] ?? '30000') . "\n\ttimeout server\t\t" . ($pool['server_timeout'] ?? '30000') . "\n";
		$out .= "\tretries\t\t\t" . ($pool['retries'] ?? '3') . "\n\tload-server-state-from-file\tglobal\n";
		$prefix = '';
		$dnsType = 'A,AAAA';
		if (self::yes($pool, 'transparent_clientip')) {
			if ($ipversion === 'ipv6') {
				[$prefix, $dnsType] = ['ipv6@', 'AAAA'];
			} elseif ($ipversion === 'ipv4') {
				[$prefix, $dnsType] = ['ipv4@', 'A'];
			}
			$out .= "\tsource " . $prefix . " usesrc clientip\n";
		}
		if ($optionCheck !== '') {
			$out .= "\toption\t\t\t" . $optionCheck . "\n";
		}
		$out .= self::lines((string)($pool['advanced_backend'] ?? ''));
		// ACLs, then the options the ACL expressions need, then the actions that use them.
		$acls = $this->acls(self::rows($pool, 'a_acl'), $type);
		$section = $this->aclSection($acls, $type, $ipversion, (string)($pending['frontend']['name'] ?? ''));
		$out .= implode('', array_keys($section['lines'])) . implode('', array_map(static fn(string $line): string => "\t" . $line . "\n", $section['extra']));
		$actions = '';
		$useBackends = '';
		$defaults = '';
		foreach (self::rows($pool, 'a_actionitems') as $item) {
			$action = $this->action($item, $acls, $section['client'], '', $ipversion);
			$line = "\t" . $action['text'] . ' ' . $action['condition'] . "\n";
			if (($item['action'] ?? '') === 'use_backend') {
				if ($action['condition'] === '') {
					$defaults .= "\tdefault_backend " . $action['parameter'] . $action['condition'] . "\n";
				} elseif (($item['acl'] ?? '') !== '') {
					$useBackends .= $line;
				} else {
					$defaults .= $line;
				}
			} else {
				$actions .= $line;
			}
		}
		$out .= $actions;
		$advanced = isset($pool['advanced']) ? ' ' . $pool['advanced'] : '';
		$interval = $checkType === 'none' ? '' : ' check inter ' . ($pool['checkinter'] ?? '1000');
		$agent = self::yes($pool, 'agent_check') ? ' agent-check agent-inter ' . ($pool['agent_inter'] ?? '') . ' agent-port ' . ($pool['agent_port'] ?? '') : '';
		foreach (self::rows($pool, 'ha_servers') as $server) {
			$out .= $this->serverLines($server, $type, $offset, $prefix, $dnsType, $ipversion, $resolvers, $interval . $checkPort . $agent, $serverOptions, $advanced);
		}
		return $out . "\n";
	}

	private function httpBackendOptions(array $pool, string $name): string {
		$out = '';
		if (self::yes($pool, 'persist_cookie_enabled')) {
			$mode = Catalog::cookieModes()[$pool['persist_cookie_mode'] ?? 'passive'] ?? Catalog::cookieModes()['passive'];
			$cookie = str_replace('<cookie name>', (string)($pool['persist_cookie_name'] ?? ''), explode("\n", $mode['syntax'])[0]);
			$cookie .= self::yes($pool, 'persist_cookie_cachable') ? '' : ' nocache';
			foreach (['persist_cookie_postonly' => ' postonly', 'persist_cookie_httponly' => ' httponly', 'persist_cookie_secure' => ' secure'] as $field => $word) {
				$cookie .= self::yes($pool, $field) ? $word : '';
			}
			$cookie .= isset($pool['haproxy_cookie_maxidle']) ? ' maxidle ' . $pool['haproxy_cookie_maxidle'] : '';
			$cookie .= isset($pool['haproxy_cookie_maxlife']) ? ' maxlife ' . $pool['haproxy_cookie_maxlife'] : '';
			$cookie .= isset($pool['haproxy_cookie_dynamic_cookie_key']) ? ' dynamic' : '';
			foreach (explode(' ', (string)($pool['haproxy_cookie_domains'] ?? '')) as $domain) {
				$cookie .= trim($domain) === '' ? '' : ' domain ' . trim($domain);
			}
			$out .= "\t" . $cookie . "\n";
			if (isset($pool['haproxy_cookie_dynamic_cookie_key'])) {
				$out .= "\tdynamic-cookie-key " . $pool['haproxy_cookie_dynamic_cookie_key'] . "\n";
			}
		}
		if (ctype_digit((string)($pool['strict_transport_security'] ?? ''))) {
			$out .= "\thttp-response set-header Strict-Transport-Security max-age=" . $pool['strict_transport_security'] . ";\n";
		}
		if (self::yes($pool, 'cookie_attribute_secure')) {
			$out .= "\thttp-response replace-header Set-Cookie \"^((?:(?!; [Ss]ecure\\b).)*)\\$\" \"\\1; secure\" if { ssl_fc }\n";
		}
		if (self::yes($pool, 'stats_enabled')) {
			$out .= "\tstats\t\t\tenable\n";
			$out .= isset($pool['stats_uri']) ? "\tstats\t\t\turi " . $pool['stats_uri'] . "\n" : '';
			$out .= "\tstats\t\t\trealm " . (isset($pool['stats_realm']) ? self::escape($pool['stats_realm']) : '.') . "\n";
			if (isset($pool['stats_username'], $pool['stats_password'])) {
				$out .= "\tstats\t\t\tauth " . self::escape($pool['stats_username']) . ':' . self::escape($pool['stats_password']) . "\n";
			}
			$out .= self::yes($pool, 'stats_admin') ? "\tstats\t\t\tadmin if TRUE\n" : '';
			$out .= isset($pool['stats_node']) ? "\tstats\t\t\tshow-node " . $pool['stats_node'] . "\n" : '';
			$out .= isset($pool['stats_desc']) ? "\tstats\t\t\tshow-desc " . self::escape($pool['stats_desc']) . "\n" : '';
			$out .= isset($pool['stats_refresh']) ? "\tstats\t\t\trefresh " . $pool['stats_refresh'] . "\n" : '';
			foreach (isset($pool['stats_scope']) ? explode(',', $pool['stats_scope']) : [] as $scope) {
				$out .= "\tstats\t\t\tscope " . $scope . "\n";
			}
		}
		return $out . $this->errorFiles(self::rows($pool, 'errorfiles'), $name);
	}

	private function stickiness(array $pool, string $type): string {
		$table = ' size ' . ($pool['persist_stick_tablesize'] ?? '') . ' expire ' . ($pool['persist_stick_expire'] ?? '');
		return match ($pool['persist_sticky_type'] ?? 'none') {
			'stick_sslsessionid' => $type === 'https' ? "\ttcp-request inspect-delay 5s\n\tstick-table type binary len 32" . $table . "\n\tacl clienthello req.ssl_hello_type 1\n"
				. "\tacl serverhello res.ssl_hello_type 2\n\ttcp-request content accept if clienthello\n\ttcp-response content accept if serverhello\n"
				. "\tstick on payload_lv(43,1) if clienthello\n\tstick store-response payload_lv(43,1) if serverhello\n" : '',
			'stick_rdp_cookie' => "\tstick-table type binary len 32" . $table . "\n\tstick on req.rdp_cookie(mstshash)\n",
			'stick_sourceipv4', 'stick_sourceipv6' => "\tstick-table type ip" . $table . "\n\tstick on src\n",
			'stick_cookie_value' => $type === 'http' ? "\tstick-table type string len " . ($pool['persist_stick_length'] ?? '') . $table . "\n\tstick store-response res.cook("
				. ($pool['persist_stick_cookiename'] ?? '') . ")\n\tstick on req.cook(" . ($pool['persist_stick_cookiename'] ?? '') . ")\n" : '',
			default => '',
		};
	}

	private function serverLines(array $server, string $type, int $offset, string $prefix, string $dnsType, string $ipversion, bool $resolvers, string $checks,
		string $serverOptions, string $advanced): string {
		if (($server['status'] ?? '') === 'inactive') {
			return '';
		}
		$cookie = isset($server['cookie']) && $type === 'http' ? ' cookie ' . $server['cookie'] : '';
		$name = (string)($server['name'] ?? $server['address'] ?? '');
		$status = (string)($server['status'] ?? '');
		$backup = $status !== 'active' ? $status : '';
		$ssl = '';
		$caFile = $crlFile = $crtFile = $verifyNone = $verifyHost = '';
		if (self::yes($server, 'ssl') || self::yes($server, 'checkssl')) {
			$ssl .= self::yes($server, 'ssl') ? ' ssl' : '';
			$ssl .= self::yes($server, 'checkssl') ? ' check-ssl' : '';
			if (!self::yes($server, 'sslserververify')) {
				$verifyNone = ' verify none';
			} else {
				$verifyHost = isset($server['verifyhost']) ? ' verifyhost ' . $server['verifyhost'] : '';
				$ca = (string)($server['ssl_server_ca'] ?? '');
				$caFile = ' ca-file ' . $this->write('ca_' . $ca . '.pem', $this->material->certificate($ca));
				if (($server['ssl_server_crl'] ?? '') !== '') {
					$crlFile = ' crl-file ' . $this->write('crl_' . $server['ssl_server_crl'] . '.pem', $this->material->revocationList($server['ssl_server_crl']));
				}
			}
			if (($server['ssl_server_clientcert'] ?? '') !== '') {
				$crtFile = ' crt ' . $this->write('server_clientcert_' . $server['ssl_server_clientcert'] . '.pem', $this->material->certificate($server['ssl_server_clientcert'], true));
			}
		}
		$weight = ctype_digit((string)($server['weight'] ?? '')) ? ' weight ' . $server['weight'] : '';
		$maxconn = ctype_digit((string)($server['maxconn'] ?? '')) ? ' maxconn ' . $server['maxconn'] : '';
		$address = (string)($server['address'] ?? '');
		$serverPrefix = str_contains($address, '@') ? substr($address, 0, (int)strpos($address, '@') + 1) : '';
		$bare = str_contains($address, '@') ? substr($address, (int)strpos($address, '@') + 1) : $address;
		if ($prefix !== '' && $serverPrefix !== '' && $serverPrefix !== $prefix) {
			return '';
		}
		$socket = false;
		$targets = [];
		if (($server['forwardto'] ?? '') !== '') {
			$socket = true;
			$targets[] = '/' . $server['forwardto'] . '.socket send-proxy-v2-ssl-cn';
		} elseif ($serverPrefix === 'unix@' || Rules::ip($bare) || $resolvers) {
			$targets[] = $bare;
		} elseif (Rules::hostname($bare)) {
			foreach (explode(',', $dnsType) as $record) {
				array_push($targets, ...($this->dns)($bare, $record));
			}
		}
		$out = '';
		foreach ($targets as $counter => $target) {
			if (Rules::ip($target)) {
				if (($ipversion === 'ipv4' && !Rules::ipv4($target)) || ($ipversion === 'ipv6' && !Rules::ipv6($target))) {
					continue;
				}
			} elseif (!$socket && $serverPrefix === '') {
				$target = $prefix . $target;
			}
			$target .= isset($server['port']) ? ':' . $server['port'] : '';
			$target = $serverPrefix . $target;
			$serverName = $name;
			$identifier = '';
			if (count($targets) > 1) {
				$serverName .= '_' . $counter;
			} elseif (ctype_digit((string)($server['id'] ?? ''))) {
				$identifier = ' id ' . ((int)$server['id'] + $offset);
			}
			$keyword = isset($server['istemplate']) && ctype_digit((string)$server['istemplate']) ? "\tserver-template\t\t\t" . $serverName . ' ' . $server['istemplate'] . ' ' : "\tserver\t\t\t" . $serverName . ' ';
			$out .= $keyword . $target . $identifier . $ssl . $cookie . $checks . ' ' . $backup . $weight . $maxconn . $caFile . $crlFile . $verifyNone . $verifyHost . $crtFile
				. $serverOptions . $advanced . ' ' . ($server['advanced'] ?? '') . "\n";
		}
		return $out;
	}

	// -- the whole file ---------------------------------------------------------------------------------------------------------------------

	public function render(): Rendered {
		$this->files = $this->ocsp = $this->issues = $this->pending = [];
		if ($this->withheld) {
			$this->issues[] = 'Advanced pass-through text and Lua scripts are not confirmed on this appliance and are left out. A user with the HAProxy advanced privilege must confirm them.';
		}
		$config = "# Generated by FreeSense, do not edit.\n" . $this->globalSection() . $this->mailersAndResolvers();
		$binds = [];
		foreach ($this->data['frontends'] as $frontend) {
			if (($frontend['status'] ?? '') !== 'active') {
				continue;
			}
			$primary = $this->primary($frontend);
			if ($primary === null) {
				$this->issues[] = 'Secondary frontend "' . ($frontend['name'] ?? '') . '" has no primary frontend.';
				continue;
			}
			$key = (string)$primary['name'];
			$binds[$key] ??= $primary + ['config' => []];
			if (!self::yes($frontend, 'secondary') && $frontend['name'] !== $binds[$key]['name']) {
				$this->issues[] = 'Multiple primary frontends for ' . $key . ', use the shared frontend option instead.';
			}
			$crt = [];
			if ($this->usesSsl($frontend, $primary)) {
				$made = $this->certificates($frontend, $key);
				$crt = $made['files'];
				if ($made['ssl'] !== '') {
					$binds[$key]['ssl_info'] = ($binds[$key]['ssl_info'] ?? '') === '' ? ' ' . ($frontend['dcertadv'] ?? '') . $made['ssl'] : $binds[$key]['ssl_info'] . $made['ssl'];
				}
			}
			$frontend['crtfiles'] = $crt;
			$binds[$key]['config'][] = $frontend;
		}
		foreach ($binds as $bind) {
			$config .= $this->frontendSection($bind);
		}
		foreach ($this->pending as $pending) {
			foreach ($this->data['backends'] as $pool) {
				if (($pool['name'] ?? null) === $pending['backend']) {
					$config .= $this->backendSection($pending, $pool);
				}
			}
		}
		$this->files['haproxy.cfg'] = $config . "\n";
		return new Rendered($config . "\n", $this->files, $this->ocsp, $this->issues, $this->usesTransparentProxying());
	}
}
