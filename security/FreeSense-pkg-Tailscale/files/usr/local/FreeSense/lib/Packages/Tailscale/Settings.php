<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** VPN > Tailscale > Settings: service, listen port, state directory, DNS and routing choices and the advertised routes. */
final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?TailscaleRuntime $runtime = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(TailscalePolicy $policy, ?array $backend): array {
		return ['enabled' => $policy->enabled, 'listenport' => $policy->listenPort, 'statedir' => $policy->stateDir, 'keepconfig' => $policy->keepConfig,
			'acceptdns' => $policy->acceptDns, 'exitnode' => $policy->exitNode, 'acceptroutes' => $policy->acceptRoutes, 'routes' => $policy->routes,
			'revision' => $policy->settingsRevision(), 'status' => $backend];
	}

	/** @return array{running:bool,online:bool,backend:string,health:list<string>}|null null when the runtime cannot be read here */
	public static function backend(TailscalePolicy $policy, ?TailscaleRuntime $runtime): ?array {
		if (!$policy->enabled || ($runtime === null && PHP_OS !== 'FreeBSD')) {
			return null;
		}
		try {
			return ($runtime ?? new TailscaleRuntime())->backend();
		} catch (RuntimeException) {
			return null;
		}
	}

	public function values(): array {
		$policy = TailscalePolicy::fromDocument($this->store->document());
		return self::snapshot($policy, self::backend($policy, $this->runtime));
	}

	public function serviceState(): string {
		$policy = TailscalePolicy::fromDocument($this->store->document());
		if (!$policy->enabled) {
			return 'disabled';
		}
		$backend = self::backend($policy, $this->runtime);
		return $backend === null ? 'unavailable' : ($backend['running'] ? 'running' : 'stopped');
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$policy = TailscalePolicy::fromDocument($doc);
		if (($fields['revision'] ?? null) !== $policy->settingsRevision()) {
			throw new DomainException('The Tailscale settings changed. Reload before continuing.');
		}
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			if ($this->runtime === null) {
				LocalAdministrator::requireFreeBsd();
			}
			($this->runtime ?? new TailscaleRuntime())->apply($policy);
			return self::snapshot($policy, null);
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown Tailscale operation.');
		}
		$next = $policy->withSettings(PackageRegistration::installed(dirname(__DIR__, 4))['tailscale']->draftFields('save', $fields));
		$next->writeSettings($doc);
		return self::snapshot($next, null);
	}
}
