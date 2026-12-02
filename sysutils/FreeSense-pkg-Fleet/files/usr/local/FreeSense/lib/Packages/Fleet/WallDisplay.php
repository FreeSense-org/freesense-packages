<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;

/** Least-privilege projection for an attended wall screen. Never include a node identifier or inventory label. */
final readonly class WallDisplay implements PackagePage {
	private ControllerVault $vault;

	public function __construct(?ControllerVault $vault = null) {
		$this->vault = $vault ?? new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		return $this->vault->inspect(static function (array $db): array {
			$now = time();
			$counts = array_fill_keys(['Online','Unreachable','Status stale','Transport pending'], 0);
			$latest = null;
			foreach ($db['nodes'] as $node) {
				$counts[ControllerPolling::management($node,$now)]++;
				if (isset($node['lastPoll'])) $latest = max($latest ?? 0, $node['lastPoll']);
			}
			return ['counts'=>$counts, 'lastPoll'=>$latest, 'at'=>$now];
		});
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The Fleet wall display is read-only.');
	}
}
