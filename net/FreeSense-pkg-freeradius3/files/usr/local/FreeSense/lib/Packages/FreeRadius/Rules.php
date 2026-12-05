<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

use FreeSense\Validation\InvalidField;

/**
 * The input rules of the FreeRADIUS pages: the checks of the 1.2 pages, plus the rule that no free text can reach a native
 * configuration file as syntax (quotes, line breaks, program or script expansions).
 */
final class Rules {
	private const string DESCRIPTION = '/\A[a-zA-Z0-9 _,.;:+=()-]*\z/';
	/** Expansions that run programs or scripts. */
	private const string PROGRAM = '/(?:%\{\s*(?:exec|perl|python|lua|java|javascript|tcl|php|ruby)\b|`|\$\()/i';
	private const array MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
	/** Attributes that execute programs on the server, or that would redirect the configuration itself. */
	private const array FORBIDDEN_ATTRIBUTES = ['exec-program', 'exec-program-wait', 'auth-type'];

	/** @var array<string,array<string,string>> page => field => rule */
	private const array RULES = [
		'users' => ['description' => 'description', 'varuserswisprredirectionurl' => 'url', 'varuserssimultaneousconnect' => 'int:0:65535',
			'varusersframedipaddress' => 'ip4', 'varusersframedipnetmask' => 'netmask', 'varusersframedroute' => 'route4',
			'varusersframedip6address' => 'ip6OrPrefix', 'varusersframedip6route' => 'route6', 'varusersvlanid' => 'int:1:4094',
			'varusersexpiration' => 'date', 'varuserssessiontimeout' => 'int:0:4294967295', 'varuserslogintime' => 'loginTime',
			'varusersamountoftime' => 'int:0:100000000', 'varusersmaxbandwidthdown' => 'int:0:4294967', 'varusersmaxbandwidthup' => 'int:0:4294967',
			'varusersacctinteriminterval' => 'interim', 'varuserstopadditionaloptions' => 'attributes', 'varuserscheckitemsadditionaloptions' => 'attributes',
			'varusersreplyitemsadditionaloptions' => 'attributes'],
		'macs' => ['varmacsaddress' => 'mac', 'description' => 'description', 'varmacsswisprredirectionurl' => 'url', 'varmacssimultaneousconnect' => 'int:0:65535',
			'varmacsframedipaddress' => 'ip4', 'varmacsframedipnetmask' => 'netmask', 'varmacsframedroute' => 'route4',
			'varmacsframedip6address' => 'ip6OrPrefix', 'varmacsframedip6route' => 'route6', 'varmacsvlanid' => 'int:1:4094',
			'varmacsexpiration' => 'date', 'varmacssessiontimeout' => 'int:0:4294967295', 'varmacslogintime' => 'loginTime',
			'varmacsamountoftime' => 'int:0:100000000', 'varmacsmaxbandwidthdown' => 'int:0:4294967', 'varmacsmaxbandwidthup' => 'int:0:4294967',
			'varmacsacctinteriminterval' => 'interim', 'varmacstopadditionaloptions' => 'attributes', 'varmacscheckitemsadditionaloptions' => 'attributes',
			'varmacsreplyitemsadditionaloptions' => 'attributes'],
		'clients' => ['varclientshortname' => 'shortname', 'description' => 'description', 'varclientmaxconnections' => 'int:0:65535',
			'varclientlogininput' => 'plain', 'varclientpasswordinput' => 'plain'],
		'interfaces' => ['varinterfaceport' => 'int:1:65535', 'description' => 'description'],
		'settings' => ['varsettingsmaxrequests' => 'int:256:2147483647', 'varsettingsmaxrequesttime' => 'int:5:120', 'varsettingscleanupdelay' => 'int:2:10',
			'varsettingsmaxattributes' => 'int:0:65535', 'varsettingsrejectdelay' => 'int:0:5', 'varsettingsstartservers' => 'int:1:1024',
			'varsettingsmaxservers' => 'int:1:1024', 'varsettingsminspareservers' => 'int:1:1024', 'varsettingsmaxspareservers' => 'int:1:1024',
			'varsettingsmaxqueuesize' => 'int:2:1048576', 'varsettingsmaxrequestsperserver' => 'int:0:2147483647',
			'varsettingsauthbadpassmessage' => 'plain', 'varsettingsauthgoodpassmessage' => 'plain'],
		'eap' => ['vareapconfmaxsessions' => 'int:1:2147483647', 'vareapconftimerexpire' => 'int:1:3600', 'vareapconffragmentsize' => 'int:64:4096',
			'vareapconfcachelifetime' => 'int:1:8760', 'vareapconfcachemaxentries' => 'int:1:1000000', 'vareapconfocspurl' => 'url', 'vareapconfcasubject' => 'plain'],
		'sql' => [], 'ldap' => [], 'ldap2' => [],
	];

	private static function fail(string $field, string $message): never {
		throw new InvalidField($field, $message);
	}

	/**
	 * @param array<string,string|bool> $values the page's normalized fields
	 * @throws InvalidField
	 */
	public static function check(string $page, array $values): void {
		foreach ($values as $name => $value) {
			if (is_string($value) && $value !== '' && (preg_match('/[\x00-\x1f\x7f]/', $value) === 1 || preg_match(self::PROGRAM, $value) === 1)) {
				self::fail($name, 'Remove control characters and program or script expansions from this field.');
			}
		}
		foreach (self::RULES[$page] ?? [] as $name => $rule) {
			$value = $values[$name] ?? '';
			if ($value !== '' && is_string($value)) {
				self::rule($name, $rule, $value, $values);
			}
		}
		match ($page) {
			'users' => self::users($values), 'macs' => self::macs($values), 'clients' => self::clients($values), 'interfaces' => self::interfaces($values),
			'settings' => self::settings($values), 'eap' => self::eap($values), 'sql' => self::sql($values), 'ldap' => self::ldap($values, ''),
			'ldap2' => self::ldap($values, '2'),
		};
	}

	private static function rule(string $name, string $rule, string $value, array $all): void {
		[$kind, $min, $max] = array_pad(explode(':', $rule), 3, null);
		switch ($kind) {
			case 'int':
				if (preg_match('/\A(?:0|[1-9][0-9]{0,18})\z/', $value) !== 1) {
					self::fail($name, 'Enter a whole number.');
				}
				if ((int)$value < (int)$min || (int)$value > (int)$max) {
					self::fail($name, 'Enter a number from ' . $min . ' to ' . $max . '.');
				}
				return;
			case 'description':
				if (preg_match(self::DESCRIPTION, $value) !== 1) {
					self::fail($name, 'Use only letters, digits, spaces and _ , . ; : + = ( ) - in the description.');
				}
				return;
			case 'plain':
				if (preg_match('/["\\\\]/', $value) === 1) {
					self::fail($name, 'Quotes and backslashes are not allowed in this field.');
				}
				return;
			case 'shortname':
				if (preg_match('/\A[a-zA-Z0-9_.-]{1,64}\z/', $value) !== 1) {
					self::fail($name, 'Use only letters, digits, underscore, period and hyphen.');
				}
				return;
			case 'url':
				if (!self::url($value)) {
					self::fail($name, 'Enter a valid HTTP or HTTPS URL.');
				}
				return;
			case 'ip4':
				if (filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
					self::fail($name, 'Enter a valid IPv4 address.');
				}
				return;
			case 'netmask':
				if (!self::netmask($value)) {
					self::fail($name, 'Enter a valid subnet mask.');
				}
				return;
			case 'ip6OrPrefix':
				if (!self::ip6OrPrefix($value)) {
					self::fail($name, 'Enter a valid IPv6 address or IPv6 prefix.');
				}
				return;
			case 'route4':
			case 'route6':
				if (!self::route($value, $kind === 'route4' ? 4 : 6)) {
					self::fail($name, $kind === 'route4' ? 'Enter a route as: subnet gateway metric (for example 192.168.10.0/24 192.168.10.1 1).'
						: 'Enter a route as: prefix gateway metric (for example 2001:db8:0:106::/64 2001:db8::106:a00:20ff:fe99:a998 1).');
				}
				return;
			case 'date':
				if (!self::date($value)) {
					self::fail($name, 'Enter the date as month day year, for example Jan 31 2030.');
				}
				return;
			case 'loginTime':
				if (preg_match('/\A[a-zA-Z0-9,|-]{1,128}\z/', $value) !== 1) {
					self::fail($name, 'Use only letters, digits, comma, vertical bar and hyphen.');
				}
				return;
			case 'interim':
				if (preg_match('/\A[1-9][0-9]{0,8}\z/', $value) !== 1 || (int)$value <= 60) {
					self::fail($name, 'Enter a whole number of seconds larger than 60.');
				}
				return;
			case 'mac':
				if (preg_match('/\A[0-9a-fA-F]{2}(?:([:-])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){4}|[0-9a-fA-F]{10})\z/', $value) !== 1) {
					self::fail($name, 'Enter a MAC address such as 00:11:22:33:44:55.');
				}
				return;
			case 'attributes':
				self::attributes($name, $value);
				return;
		}
	}

	public static function url(string $value): bool {
		$parts = parse_url($value);
		return strlen($value) <= 255 && is_array($parts) && in_array($parts['scheme'] ?? '', ['http', 'https'], true) && ($parts['host'] ?? '') !== ''
			&& preg_match('/\A[A-Za-z0-9._~:\/?#\[\]@!$&\'()*+,;=%-]+\z/', $value) === 1 && !str_contains($value, "'");
	}

	private static function netmask(string $mask): bool {
		$long = filter_var($mask, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false ? null : ip2long($mask);
		if ($long === null) {
			return false;
		}
		$inverted = ~$long & 0xFFFFFFFF;
		return ($inverted & ($inverted + 1)) === 0;
	}

	public static function ip6OrPrefix(string $value): bool {
		if (preg_match('~\A([0-9a-fA-F:.]+)(?:/([0-9]{1,3}))?\z~', $value, $parts) !== 1) {
			return false;
		}
		return filter_var($parts[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && (!isset($parts[2]) || (int)$parts[2] <= 128);
	}

	private static function route(string $value, int $family): bool {
		$parts = explode(' ', $value);
		if (count($parts) < 3 || count($parts) > 6) {
			return false;
		}
		$flag = $family === 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
		$prefix = explode('/', $parts[0], 2);
		if (filter_var($prefix[0], FILTER_VALIDATE_IP, $flag) === false || (isset($prefix[1]) && (!ctype_digit($prefix[1]) || (int)$prefix[1] > ($family === 4 ? 32 : 128)))
			|| filter_var($parts[1], FILTER_VALIDATE_IP, $flag) === false) {
			return false;
		}
		return array_all(array_slice($parts, 2), static fn(string $metric): bool => preg_match('/\A[0-9]{1,5}\z/', $metric) === 1);
	}

	private static function date(string $value): bool {
		if (preg_match('/\A(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([0-9]{1,2}) ([0-9]{4})\z/', $value, $parts) !== 1) {
			return false;
		}
		return checkdate(array_search($parts[1], self::MONTHS, true) + 1, (int)$parts[2], (int)$parts[3]) && (int)$parts[3] >= 1970;
	}

	/**
	 * Expert attribute lines separated by a vertical bar, as 1.2 takes them: `Name op value[, Name op value]`. A line must be
	 * well formed and cannot name an attribute that runs programs or sets the authentication type.
	 */
	public static function attributes(string $name, string $value): void {
		foreach (self::attributeLines($value) as $line) {
			if (!self::attributeLine($line)) {
				self::fail($name, 'Each attribute must be written as Name = value, Name := value or Name += value.');
			}
		}
	}

	/** @return list<string> */
	public static function attributeLines(string $value): array {
		return array_values(array_filter(array_map('trim', explode('|', $value)), static fn(string $line): bool => $line !== ''));
	}

	private static function attributeLine(string $line): bool {
		// Split on commas that are outside quotes.
		preg_match_all('/(?:[^,"]|"(?:[^"\\\\]|\\\\.)*")+/', $line, $parts);
		if (implode(',', $parts[0]) !== $line) {
			return false;
		}
		foreach ($parts[0] as $item) {
			if (preg_match('/\A\s*([A-Za-z][A-Za-z0-9_:.-]{0,63})\s*(=~|!~|:=|\+=|==|!=|<=|>=|=|<|>)\s*("(?:[^"\\\\]|\\\\.)*"|[A-Za-z0-9_.:\/@%+*-]{1,255})\s*\z/', $item, $found) !== 1
				|| in_array(strtolower(substr(strrchr(':' . $found[1], ':'), 1)), self::FORBIDDEN_ATTRIBUTES, true)) {
				return false;
			}
		}
		return $parts[0] !== [];
	}

	private static function usernameAndPassword(string $page, array $v, string $usernameField, string $passwordField): void {
		unset($page);
		$name = (string)($v[$usernameField] ?? '');
		if (preg_match('/["\\\\]/', $name) === 1 || strlen($name) > 64 || preg_match('/\s/', $name) === 1) {
			self::fail($usernameField, 'Use at most 64 characters without spaces, quotes or backslashes.');
		}
		if (isset($v[$passwordField]) && is_string($v[$passwordField])) {
			if (preg_match('/["\\\\]/', $v[$passwordField]) === 1) {
				self::fail($passwordField, 'Quotes and backslashes are not allowed in the password.');
			}
			if (strlen($v[$passwordField]) > 128) {
				self::fail($passwordField, 'Use at most 128 characters.');
			}
		}
	}

	private static function users(array $v): void {
		self::usernameAndPassword('users', $v, 'varusersusername', 'varuserspassword');
		$encryption = (string)($v['varuserspasswordencryption'] ?? '');
		$password = (string)($v['varuserspassword'] ?? '');
		if ($password !== '' && in_array($encryption, ['MD5-Password-hashed', 'NT-Password-hashed'], true) && preg_match('/\A[0-9a-fA-F]{32}\z/', $password) !== 1) {
			self::fail('varuserspassword', 'A hashed password is 32 hexadecimal characters.');
		}
		self::timeOptions($v, 'varusers');
		self::netmaskNeedsAddress($v, 'varusers');
	}

	private static function timeOptions(array $v, string $prefix): void {
		if (($v[$prefix . 'amountoftime'] ?? '') !== '' && !in_array($v[$prefix . 'pointoftime'] ?? '', ['Daily', 'Weekly', 'Monthly', 'Forever'], true)) {
			self::fail($prefix . 'pointoftime', 'Choose the time period.');
		}
	}

	private static function netmaskNeedsAddress(array $v, string $prefix): void {
		if (($v[$prefix . 'framedipnetmask'] ?? '') !== '' && ($v[$prefix . 'framedipaddress'] ?? '') === '') {
			self::fail($prefix . 'framedipnetmask', 'To specify a subnet mask, enter the IPv4 address too.');
		}
	}

	private static function macs(array $v): void {
		self::timeOptions($v, 'varmacs');
		self::netmaskNeedsAddress($v, 'varmacs');
	}

	private static function clients(array $v): void {
		$ip = (string)($v['varclientip'] ?? '');
		$version = (string)($v['varclientipversion'] ?? 'ipaddr');
		if ($ip === '') {
			self::fail('varclientip', 'Enter the client address.');
		}
		if ($ip !== '*') {
			$parts = explode('/', $ip, 2);
			$flag = $version === 'ipaddr' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
			$limit = $version === 'ipaddr' ? 32 : 128;
			if (filter_var($parts[0], FILTER_VALIDATE_IP, $flag) === false || (isset($parts[1]) && (!ctype_digit($parts[1]) || (int)$parts[1] < 1 || (int)$parts[1] > $limit))) {
				self::fail('varclientip', $version === 'ipaddr' ? 'Enter a valid IPv4 address, optionally with a prefix length, or *.'
					: 'Enter a valid IPv6 address, optionally with a prefix length, or *.');
			}
		}
		$shortname = (string)($v['varclientshortname'] ?? '');
		if ($shortname === '') {
			self::fail('varclientshortname', 'Enter a short name.');
		}
		$secret = $v['varclientsharedsecret'] ?? null;
		if (is_string($secret) && $secret !== '') {
			if (strlen($secret) > 31) {
				self::fail('varclientsharedsecret', 'FreeRADIUS is limited to 31 characters for a shared secret.');
			}
			if (preg_match('/["\\\\\s]/', $secret) === 1) {
				self::fail('varclientsharedsecret', 'Spaces, quotes and backslashes are not allowed in the shared secret.');
			}
		}
	}

	private static function interfaces(array $v): void {
		$ip = (string)($v['varinterfaceip'] ?? '');
		$version = (string)($v['varinterfaceipversion'] ?? 'ipaddr');
		if ($ip === '') {
			self::fail('varinterfaceip', 'Enter the interface address.');
		}
		if ($ip !== '*' && filter_var($ip, FILTER_VALIDATE_IP, $version === 'ipaddr' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6) === false) {
			self::fail('varinterfaceip', $version === 'ipaddr' ? 'Enter a valid IPv4 address or *.' : 'Enter a valid IPv6 address or *.');
		}
		if (($v['varinterfaceport'] ?? '') === '') {
			self::fail('varinterfaceport', 'Enter the port.');
		}
	}

	private static function settings(array $v): void {
		$servers = array_map(static fn(string $key): int => (int)($v[$key] ?: 0), ['varsettingsstartservers', 'varsettingsminspareservers', 'varsettingsmaxspareservers', 'varsettingsmaxservers']);
		[$start, $minSpare, $maxSpare, $max] = $servers;
		if ($maxSpare !== 0 && $minSpare > $maxSpare) {
			self::fail('varsettingsminspareservers', 'The minimum of spare servers cannot exceed the maximum.');
		}
		if ($max !== 0 && ($start > $max || $maxSpare > $max)) {
			self::fail('varsettingsmaxservers', 'The maximum number of threads cannot be below the start or spare thread counts.');
		}
	}

	private static function eap(array $v): void {
		if (($v['vareapconfdisableweakeaptypes'] ?? false) === true && in_array($v['vareapconfdefaulteaptype'] ?? '', ['md5', 'gtc'], true)) {
			self::fail('vareapconfdefaulteaptype', 'The default EAP type cannot be a weak type while weak EAP types are disabled.');
		}
		foreach (['vareapconfttlsdefaulteaptype', 'vareapconfpeapdefaulteaptype'] as $tunnel) {
			if (($v['vareapconfdisableweakeaptypes'] ?? false) === true && in_array($v[$tunnel] ?? '', ['md5', 'gtc'], true)) {
				self::fail($tunnel, 'The default EAP type cannot be a weak type while weak EAP types are disabled.');
			}
		}
	}

	public static function hostOrAddress(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP) !== false || preg_match('/\A(?=.{1,253}\z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z/', $value) === 1;
	}

	private static function sql(array $v): void {
		foreach (['varsqlconf', 'varsqlconf2'] as $prefix) {
			$enabled = ($v[$prefix . 'includeenable'] ?? false) === true;
			foreach (['server' => 'host', 'login' => 'login', 'radiusdb' => 'identifier', 'port' => 'port', 'password' => 'password',
				'accttable1' => 'identifier', 'accttable2' => 'identifier', 'postauthtable' => 'identifier', 'authchecktable' => 'identifier', 'authreplytable' => 'identifier',
				'groupchecktable' => 'identifier', 'groupreplytable' => 'identifier', 'usergrouptable' => 'identifier', 'nastable' => 'identifier'] as $suffix => $kind) {
				$name = $prefix . $suffix;
				$value = $v[$name] ?? '';
				if (!is_string($value) || ($value === '' && !($enabled && $suffix !== 'password'))) {
					if ($enabled && $value === '' && $suffix !== 'password') {
						self::fail($name, 'This field must not be empty while SQL support is enabled.');
					}
					continue;
				}
				if ($value === '') {
					continue;
				}
				$ok = match ($kind) {
					'host' => self::hostOrAddress($value),
					'login' => preg_match('/\A[A-Za-z0-9_.@-]{1,64}\z/', $value) === 1,
					'identifier' => preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,63}\z/', $value) === 1,
					'port' => preg_match('/\A[1-9][0-9]{0,4}\z/', $value) === 1 && (int)$value <= 65535,
					'password' => preg_match('/["\\\\]/', $value) !== 1,
				};
				if (!$ok) {
					self::fail($name, match ($kind) {
						'host' => 'Enter a valid host name or IP address.', 'login' => 'Use letters, digits, underscore, period, @ and hyphen.',
						'identifier' => 'Use letters, digits and underscore, starting with a letter.', 'port' => 'Enter a port from 1 to 65535.',
						'password' => 'Quotes and backslashes are not allowed in the password.',
					});
				}
			}
			foreach (['connectfailureretrydelay' => [1, 3600], 'numsqlsocks' => [1, 256], 'lifetime' => [0, 86400], 'maxqueries' => [0, 1000000]] as $suffix => [$min, $max]) {
				$value = $v[$prefix . $suffix] ?? '';
				if ($value !== '' && (preg_match('/\A[0-9]{1,8}\z/', (string)$value) !== 1 || (int)$value < $min || (int)$value > $max)) {
					self::fail($prefix . $suffix, 'Enter a number from ' . $min . ' to ' . $max . '.');
				}
			}
		}
	}

	private static function ldap(array $v, string $n): void {
		$p = 'varmodulesldap' . $n;
		$enabled = (($v[$p . 'enableauthorize'] ?? false) === true) || (($v[$p . 'enableauthenticate'] ?? false) === true);
		foreach (['server' => 'host', 'serverport' => 'port', 'ldapconnectionsnumber' => 'int:1:256', 'timeout' => 'int:1:300', 'timelimit' => 'int:1:300', 'nettimeout' => 'int:1:300',
			'keepaliveidle' => 'int:1:86400', 'keepaliveprobes' => 'int:1:100', 'keepaliveinterval' => 'int:1:86400'] as $suffix => $rule) {
			$name = $p . $suffix;
			$value = (string)($v[$name] ?? '');
			if ($value === '') {
				if ($enabled && in_array($suffix, ['server', 'serverport'], true)) {
					self::fail($name, 'This field must not be empty while LDAP support is enabled.');
				}
				continue;
			}
			if ($rule === 'host') {
				if (!self::hostOrAddress($value)) {
					self::fail($name, 'Enter a valid host name or IP address.');
				}
			} elseif ($rule === 'port') {
				if (preg_match('/\A[1-9][0-9]{0,4}\z/', $value) !== 1 || (int)$value > 65535) {
					self::fail($name, 'Enter a port from 1 to 65535.');
				}
			} else {
				self::rule($name, $rule, $value, $v);
			}
		}
		if (($v[$p . 'enablestarttls'] ?? false) === true && ($v[$p . 'enabletlssupport'] ?? false) !== true) {
			self::fail($p . 'enablestarttls', 'STARTTLS needs TLS support to be enabled.');
		}
	}
}
