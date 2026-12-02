<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Fleet\NodeUpdateInventory;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\System\Update\SystemUpdate;

final readonly class UpdateInventoryPage implements PackageQueryPage {
	public function values(): array {
		$vault=new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		return $vault->inspect(static function(array $db): array {
			$rows=[];
			foreach ($db['nodes'] as $id=>$n) {
				$sample=NodeUpdateInventory::sample($n['observation']['updates'] ?? [],time());
				$installed=$sample['installed'] ?? null;
				$offered=$sample['offered'] ?? null;
				$compare=$installed !== null && $offered !== null ? SystemUpdate::compare($offered,$installed) : null;
				$state=match(true) {
					($sample['disabled'] ?? false) => 'Checks disabled', $compare === null => 'Unknown',
					$compare > 0 => 'Update available', $compare < 0 => 'Ahead of repository', default => 'Up to date'
				};
				$rows[]=['node'=>$id,'plan'=>$sample['plan'] ?? null,'label'=>$n['label'],'state'=>$state,'channel'=>$sample['channel'] ?? null,'installed'=>$installed,
					'offered'=>$offered,'checked'=>$sample['at'] ?? null,'status'=>ControllerPolling::management($n,time())];
			}
			return ['nodes'=>$rows];
		});
	}

	public function queryValues(array $query): array {
		$values = $this->values();
		$term = trim($query['q'] ?? '');
		$values['nodes'] = array_values(array_filter($values['nodes'], static fn(array $node): bool =>
			(!isset($query['node']) || $node['node'] === $query['node'])
			&& ($term === '' || stripos(implode(' ',[$node['label'],$node['channel'],$node['installed'],$node['offered'],$node['state']]),$term) !== false)));
		return $values;
	}

	public function execute(string $operation,array $fields,DOMDocument $doc): array {
		throw new \InvalidArgumentException('Update inventory is read-only.');
	}
}
