<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;
use RuntimeException;

/** Status > Tailscale: the daemon state, the status, address, interface and netcheck sections and the package versions. */
final readonly class StatusPage implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?TailscaleRuntime $runtime = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$policy = TailscalePolicy::fromDocument($this->store->document());
		$backend = Settings::backend($policy, $this->runtime);
		$values = ['enabled' => $policy->enabled, 'backend' => $backend, 'sections' => [], 'packages' => []];
		if ($backend === null) {
			return $values;
		}
		try {
			$runtime = $this->runtime ?? new TailscaleRuntime();
			$values['packages'] = $runtime->packages();
			if ($backend['running']) {
				$values['sections'] = $runtime->sections();
			}
		} catch (RuntimeException) {
		}
		return $values;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The Tailscale status page has no operations.');
	}
}
