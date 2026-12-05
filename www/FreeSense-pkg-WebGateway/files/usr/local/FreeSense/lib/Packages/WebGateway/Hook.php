<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Packages\PackageHookChange;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\System\{CommandOutput, SupervisedDaemon};

/**
 * The transparent redirects through the package firewall hook (planning/package-pf-hook.md): the operator's interfaces and modes
 * decide which declared redirects (`http4`, `http6`, `https4`, `https6`) are on, and the proxy's health decides whether they are
 * loaded at all (fail open) or stay while the proxy is down (fail closed). The compiler renders the `rdr` rules and the tagged
 * permits; this class only chooses and saves. It runs from the CLI, outside the configuration lock the page holds.
 */
final class Hook {
	public const string PACKAGE = 'webgateway';
	public const string LOCK = '/var/run/freesense-webgateway.hook.lock';
	public const string CLI = '/usr/local/sbin/freesense-webgateway';

	/**
	 * @param list<string> $roles the assigned internal roles that exist now
	 * @return array{enable:bool,redirects:array<string,list<string>>}
	 */
	public static function plan(array $settings, bool $running, array $roles): array {
		$chosen = array_values(array_intersect($settings['interfaces'], $roles));
		sort($chosen, SORT_STRING);
		$http = in_array('intercept_http', $settings['listener_modes'], true) ? $chosen : [];
		$https = in_array('intercept_https', $settings['listener_modes'], true) ? $chosen : [];
		$redirects = array_filter(['http4' => $http, 'http6' => $http, 'https4' => $https, 'https6' => $https], static fn(array $list): bool => $list !== []);
		$enable = $settings['enable'] === 'on' && $redirects !== [] && ($running || $settings['failure_policy'] === 'closed');
		return ['enable' => $enable, 'redirects' => $enable ? $redirects : []];
	}

	/**
	 * Save the plan when it differs from what the firewall hook holds.
	 * @param ?Closure(bool,array<string,list<string>>):?string $save the hook's save path; the real one by default
	 * @return ?string null when the firewall runs the plan, else why it does not
	 */
	public static function sync(ConfigurationStore $store, Service $service, ?Closure $save = null, string $stateDir = Service::STATE_DIR): ?string {
		$doc = $store->document();
		$settings = Store::read($doc);
		$context = Context::fromDocument($doc);
		$plan = self::plan($settings, $service->status($settings)['running'], array_keys($context->roles));
		$held = PackageHookSettings::fromDocument($doc)->packages[self::PACKAGE] ?? null;
		if (($held['enable'] ?? false) === $plan['enable'] && ($held['redirects'] ?? []) === $plan['redirects']) {
			return null;
		}
		if ($held === null && !$plan['enable']) {
			return null;
		}
		$save ??= static fn(bool $enable, array $redirects): ?string => PackageHookChange::save($store, static function (DOMDocument $doc): void {
		}, self::PACKAGE, $enable, $redirects);
		$reason = $save($plan['enable'], $plan['redirects']);
		self::record($stateDir, $plan['enable'], $reason);
		return $reason;
	}

	private static function record(string $stateDir, bool $enabled, ?string $reason): void {
		if (is_dir($stateDir)) {
			@file_put_contents($stateDir . '/hook.json', json_encode(['at' => time(), 'enabled' => $enabled, 'reason' => $reason], JSON_THROW_ON_ERROR));
		}
	}

	/** @return array{at:int,enabled:bool,reason:?string}|null the outcome of the last save */
	public static function last(string $stateDir = Service::STATE_DIR): ?array {
		$text = @file_get_contents($stateDir . '/hook.json', length: 4096);
		$row = $text === false ? null : json_decode($text, true);
		return is_array($row) && is_int($row['at'] ?? null) && is_bool($row['enabled'] ?? null) && (is_string($row['reason'] ?? null) || ($row['reason'] ?? null) === null)
			? ['at' => $row['at'], 'enabled' => $row['enabled'], 'reason' => $row['reason']] : null;
	}

	/** Start the hook sync in the background: it waits for the configuration lock the caller still holds. */
	public static function schedule(): bool {
		if (PHP_OS !== 'FreeBSD') {
			return false;
		}
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/usr/bin/lockf', '-t', '120', self::LOCK, self::CLI, 'hook']),
			512, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		return $result->exitCode === 0;
	}

	/** The pre-deinstall step: drop the package's choices from the firewall. @return ?string as sync() */
	public static function forget(ConfigurationStore $store): ?string {
		return PackageHookChange::forget($store, static function (DOMDocument $doc): void {
		}, self::PACKAGE);
	}
}
