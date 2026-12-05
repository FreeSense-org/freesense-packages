<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/** VPN > Tailscale > Authentication: login server, pre-authentication key, and Logout and Clean. */
final readonly class AuthPage implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?TailscaleRuntime $runtime = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function snapshot(TailscalePolicy $policy, ?array $backend): array {
		return ['loginserver' => $policy->loginServer, 'hasKey' => $policy->hasKey(), 'revision' => $policy->authRevision(),
			'enabled' => $policy->enabled, 'status' => $backend];
	}

	public function values(): array {
		$policy = TailscalePolicy::fromDocument($this->store->document());
		return self::snapshot($policy, Settings::backend($policy, $this->runtime));
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$policy = TailscalePolicy::fromDocument($doc);
		if (($fields['revision'] ?? null) !== $policy->authRevision()) {
			throw new DomainException('The Tailscale authentication changed. Reload before continuing.');
		}
		unset($fields['revision']);
		switch ($operation) {
			case 'save':
				$checked = PackageRegistration::installed(dirname(__DIR__, 4))['tailscale-auth']->draftFields('save', $fields);
				$next = $policy->withAuthentication($checked['loginserver'], $checked['preauthkey'] ?? null);
				$next->writeAuthentication($doc);
				return self::snapshot($next, null);
			case 'apply':
			case 'clean':
				if ($fields) {
					throw new InvalidArgumentException('Unexpected Tailscale fields.');
				}
				if ($this->runtime === null) {
					LocalAdministrator::requireFreeBsd();
				}
				$runtime = $this->runtime ?? new TailscaleRuntime();
				if ($operation === 'clean') {
					$runtime->clean($policy->stateDir);
				} else {
					$runtime->apply($policy);
				}
				return self::snapshot($policy, null);
		}
		throw new InvalidArgumentException('Unknown Tailscale operation.');
	}
}
