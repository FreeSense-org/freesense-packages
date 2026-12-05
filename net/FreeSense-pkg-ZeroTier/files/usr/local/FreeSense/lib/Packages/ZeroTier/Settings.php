<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZeroTier;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** VPN > ZeroTier: the node, its networks and the per-network route consent, as on the 1.2 page. */
final readonly class Settings implements PackageServiceStatus {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?ZeroTierCli $cli = null, private ?ZeroTierService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private function cli(): ZeroTierCli {
		return $this->cli ?? new ZeroTierCli();
	}

	private function live(ZeroTierPolicy $policy): array {
		$state = ['available' => false, 'online' => false, 'address' => '', 'version' => '', 'networks' => []];
		if (!$policy->enabled || (PHP_OS !== 'FreeBSD' && $this->cli === null)) {
			return $state;
		}
		try {
			return ['available' => true, ...$this->cli()->info(), 'networks' => $this->cli()->networks()];
		} catch (RuntimeException) {
			return $state;
		}
	}

	public function values(): array {
		$policy = ZeroTierPolicy::fromDocument($this->store->document());
		$live = $this->live($policy);
		return ['enabled' => $policy->enabled, 'revision' => $policy->revision(), 'available' => $live['available'], 'online' => $live['online'],
			'address' => $live['address'], 'version' => $live['version'], 'networks' => $live['networks']];
	}

	public function serviceState(): string {
		$policy = ZeroTierPolicy::fromDocument($this->store->document());
		if (!$policy->enabled) {
			return 'disabled';
		}
		return $this->live($policy)['available'] ? 'running' : 'stopped';
	}

	private static function network(array $fields): string {
		$id = strtolower($fields['network'] ?? '');
		if (!ZeroTierCli::validNetwork($id)) {
			throw new InvalidField('network', 'The network ID must be 16 hexadecimal characters.');
		}
		return $id;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$policy = ZeroTierPolicy::fromDocument($doc);
		if (in_array($operation, ['save', 'apply'], true)) {
			if (($fields['revision'] ?? null) !== $policy->revision()) {
				throw new DomainException('The ZeroTier settings changed. Reload before continuing.');
			}
			unset($fields['revision']);
		}
		switch ($operation) {
			case 'save':
				if (array_keys($fields) !== ['enabled'] || !is_bool($fields['enabled'])) {
					throw new InvalidArgumentException('Unexpected ZeroTier settings.');
				}
				$next = ZeroTierPolicy::draft($fields['enabled']);
				$next->write($doc);
				return ['enabled' => $next->enabled, 'revision' => $next->revision()];
			case 'apply':
				if ($this->service === null) {
					LocalAdministrator::requireFreeBsd();
				}
				($this->service ?? new ZeroTierService())->apply($policy);
				return ['enabled' => $policy->enabled, 'revision' => $policy->revision()];
			case 'join':
				$this->requireEnabled($policy);
				$this->cli()->join(self::network($fields));
				return ['joined' => true];
			case 'leave':
				$this->requireEnabled($policy);
				$this->cli()->leave(self::network($fields));
				return ['left' => true];
			case 'consent':
				$this->requireEnabled($policy);
				$id = self::network($fields);
				if (!in_array($id, array_column($this->cli()->networks(), 'id'), true)) {
					throw new InvalidField('network', 'This node has not joined that network.');
				}
				$this->cli()->consent($id, array_map(static fn(string $name): bool => ($fields[$name] ?? false) === true, array_combine(ZeroTierCli::OPTIONS, ZeroTierCli::OPTIONS)));
				return ['consent' => true];
		}
		throw new InvalidArgumentException('Unknown ZeroTier operation.');
	}

	private function requireEnabled(ZeroTierPolicy $policy): void {
		if (!$policy->enabled) {
			throw new DomainException('Enable ZeroTier before changing networks.');
		}
	}
}
