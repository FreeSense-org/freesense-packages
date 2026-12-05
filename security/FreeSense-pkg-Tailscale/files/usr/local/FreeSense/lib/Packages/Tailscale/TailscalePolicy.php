<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use DOMDocument;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The saved Tailscale settings (`installedpackages/tailscale/config`) and authentication (`installedpackages/tailscaleauth/config`)
 * of the 1.2 package. The pre-authentication key is stored where 1.2 kept it (so a 1.2 backup keeps working) and is never
 * returned to a page.
 */
final readonly class TailscalePolicy {
	public const string DEFAULT_SERVER = 'https://controlplane.tailscale.com';
	public const string DEFAULT_STATE_DIR = '/usr/local/pkg/tailscale/state';
	public const int MAX_ROUTES = 64;

	/** @param list<array{route:string,description:string}> $routes */
	private function __construct(public bool $enabled, public int $listenPort, public string $stateDir, public bool $keepConfig,
		public bool $acceptDns, public bool $exitNode, public bool $acceptRoutes, public array $routes,
		public string $loginServer, #[\SensitiveParameter] private string $authKey) {}

	public static function defaults(): self {
		return new self(false, 41641, self::DEFAULT_STATE_DIR, true, true, false, false, [], self::DEFAULT_SERVER, '');
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = TailscaleConfig::section($doc, 'tailscale');
		$auth = TailscaleConfig::texts(TailscaleConfig::section($doc, 'tailscaleauth'));
		$base = self::defaults();
		if ($section === null) {
			return new self(false, $base->listenPort, $base->stateDir, true, true, false, false, [], $auth['loginserver'] ?? self::DEFAULT_SERVER, $auth['preauthkey'] ?? '');
		}
		$t = TailscaleConfig::texts($section);
		$routes = [];
		foreach (TailscaleConfig::rows($section, 'row') as $row) {
			$route = Subnet::align($row['advertisedroutevalue'] ?? '');
			if (($row['advertisedroutevalue'] ?? '') !== '' && $route !== null) {
				$routes[] = ['route' => $route, 'description' => $row['advertisedroutedescr'] ?? ''];
			}
		}
		$port = $t['listenport'] ?? '';
		return self::checked(new self(TailscaleConfig::flag($t, 'enable', false), ctype_digit($port) ? (int)$port : $base->listenPort,
			($t['statedir'] ?? '') !== '' ? $t['statedir'] : self::DEFAULT_STATE_DIR, TailscaleConfig::flag($t, 'keepconfig', false),
			TailscaleConfig::flag($t, 'acceptdns', false), TailscaleConfig::flag($t, 'exitnode', false), TailscaleConfig::flag($t, 'acceptroutes', false),
			$routes, ($auth['loginserver'] ?? '') !== '' ? $auth['loginserver'] : self::DEFAULT_SERVER, $auth['preauthkey'] ?? ''));
	}

	/** A saved value that no longer passes its rule is a damaged configuration, not something to start the daemon with. */
	private static function checked(self $policy): self {
		try {
			$policy->validate();
		} catch (InvalidField $error) {
			throw new InvalidArgumentException('Invalid saved Tailscale settings.');
		}
		return $policy;
	}

	private function validate(): void {
		if ($this->listenPort < 1 || $this->listenPort > 65535) {
			throw new InvalidField('listenport', 'Enter a port from 1 to 65535.');
		}
		if (!self::validDirectory($this->stateDir)) {
			throw new InvalidField('statedir', 'Enter an absolute directory path of letters, digits, "-", "_", "." and "/".');
		}
		if (count($this->routes) > self::MAX_ROUTES) {
			throw new InvalidField('routes', 'At most 64 routes can be advertised.');
		}
		if (!self::validServer($this->loginServer)) {
			throw new InvalidField('loginserver', 'The login server must be an HTTP or HTTPS URL without shell metacharacters.');
		}
		if ($this->authKey !== '' && preg_match('/\A[A-Za-z0-9_-]{1,256}\z/', $this->authKey) !== 1) {
			throw new InvalidField('preauthkey', 'The pre-authentication key may contain only letters, digits, "-" and "_".');
		}
	}

	public static function validDirectory(string $path): bool {
		return strlen($path) <= 200 && preg_match('~\A/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\z~', $path) === 1
			&& !in_array('..', explode('/', $path), true) && !in_array('.', explode('/', $path), true);
	}

	public static function validServer(string $url): bool {
		$parts = parse_url($url);
		return strlen($url) <= 256 && preg_match('|\Ahttps?://[A-Za-z0-9.:/_\[\]@%+~=?&#-]+\z|', $url) === 1 && is_array($parts)
			&& in_array($parts['scheme'] ?? '', ['http', 'https'], true) && ($parts['host'] ?? '') !== '' && !isset($parts['user']);
	}

	/**
	 * The settings page save. The routes are aligned to their network address before the checks, as 1.2 does.
	 * @param array<string,mixed> $fields already normalized by the registered form contract
	 */
	public function withSettings(array $fields): self {
		$routes = [];
		$seen = [];
		foreach ($fields['routes'] as $index => $row) {
			$aligned = Subnet::align($row['route']);
			if ($aligned === null) {
				throw new InvalidField('routes', 'Enter a valid IPv4 or IPv6 subnet in CIDR notation.');
			}
			if (isset($seen[$aligned])) {
				throw new InvalidField('routes', 'Each route can be advertised once.');
			}
			$seen[$aligned] = true;
			$routes[] = ['route' => $aligned, 'description' => $row['description'] ?? ''];
		}
		$next = new self($fields['enabled'], $fields['listenport'], $fields['statedir'], $fields['keepconfig'], $fields['acceptdns'],
			$fields['exitnode'], $fields['acceptroutes'], $routes, $this->loginServer, $this->authKey);
		$next->validate();
		return $next;
	}

	/** The authentication page save: an empty key keeps the saved one. */
	public function withAuthentication(string $loginServer, #[\SensitiveParameter] ?string $key): self {
		$next = new self($this->enabled, $this->listenPort, $this->stateDir, $this->keepConfig, $this->acceptDns, $this->exitNode,
			$this->acceptRoutes, $this->routes, $loginServer, $key === null || $key === '' ? $this->authKey : $key);
		$next->validate();
		return $next;
	}

	public function hasKey(): bool {
		return $this->authKey !== '';
	}

	/** Changes when the credentials the daemon was last brought up with differ, without exposing them. */
	public function credentialDigest(): string {
		return hash('sha256', $this->loginServer . "\0" . $this->authKey);
	}

	public function authKey(): string {
		return $this->authKey;
	}

	public function settingsRevision(): string {
		return hash('sha256', json_encode([$this->enabled, $this->listenPort, $this->stateDir, $this->keepConfig, $this->acceptDns, $this->exitNode,
			$this->acceptRoutes, $this->routes], JSON_THROW_ON_ERROR));
	}

	public function authRevision(): string {
		return hash('sha256', json_encode([$this->loginServer, $this->credentialDigest()], JSON_THROW_ON_ERROR));
	}

	public function writeSettings(DOMDocument $doc): void {
		$section = TailscaleConfig::section($doc, 'tailscale', true);
		TailscaleConfig::write($doc, $section, ['enable' => $this->enabled, 'listenport' => (string)$this->listenPort, 'statedir' => $this->stateDir,
			'keepconfig' => $this->keepConfig, 'acceptdns' => $this->acceptDns, 'exitnode' => $this->exitNode, 'acceptroutes' => $this->acceptRoutes]);
		TailscaleConfig::writeRows($doc, $section, 'row', array_map(static fn(array $row): array => ['advertisedroutevalue' => $row['route'],
			'advertisedroutedescr' => $row['description']], $this->routes));
	}

	public function writeAuthentication(DOMDocument $doc): void {
		TailscaleConfig::write($doc, TailscaleConfig::section($doc, 'tailscaleauth', true), ['loginserver' => $this->loginServer,
			'preauthkey' => $this->authKey === '' ? null : $this->authKey]);
	}
}
