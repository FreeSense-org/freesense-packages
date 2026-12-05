<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZeroTier;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;
use RuntimeException;

/** Status > ZeroTier Peers: the peers the node knows, their role, latency and paths. */
final readonly class PeersPage implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?ZeroTierCli $cli = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$enabled = ZeroTierPolicy::fromDocument($this->store->document())->enabled;
		if (!$enabled || (PHP_OS !== 'FreeBSD' && $this->cli === null)) {
			return ['enabled' => $enabled, 'available' => false, 'peers' => []];
		}
		try {
			$peers = ($this->cli ?? new ZeroTierCli())->peers();
		} catch (RuntimeException) {
			return ['enabled' => true, 'available' => false, 'peers' => []];
		}
		return ['enabled' => true, 'available' => true, 'peers' => array_slice($peers, 0, 1000)];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The peer list has no operations.');
	}
}
