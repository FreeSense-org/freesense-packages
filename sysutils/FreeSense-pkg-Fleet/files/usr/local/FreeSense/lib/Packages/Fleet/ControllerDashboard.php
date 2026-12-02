<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\System\Update\SystemUpdate;

final readonly class ControllerDashboard implements PackageQueryPage {
	private ControllerVault $vault;
	private const array STATES=['Online'=>'online','Unreachable'=>'unreachable','Status stale'=>'stale','Transport pending'=>'pending'];

	public function __construct(?ControllerVault $vault = null) {
		$this->vault = $vault ?? new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$view=(new ControllerCatalog($this->vault))->view(false);
		$nodes=$view['nodes'];
		usort($nodes,static fn(array $a,array $b):int=>strnatcasecmp($a['label'],$b['label']) ?: strcmp($a['node'],$b['node']));
		$versions=array_values(array_unique(array_filter(array_column($nodes,'version'),static fn(string $v):bool=>$v!=='')));
		usort($versions,static function(string $a,string $b):int {
			$validA=SystemUpdate::versionValid($a); $validB=SystemUpdate::versionValid($b);
			if ($validA!==$validB) return $validB <=> $validA;
			return ($validA ? SystemUpdate::compare($b,$a) : strnatcasecmp($b,$a)) ?: strcmp($b,$a);
		});
		$versionOrder=array_flip($versions);
		foreach ($nodes as $index=>&$node) {
			$node['inventoryState']=self::STATES[$node['management']];
			$attention=match ($node['inventoryState']) {
				'unreachable'=>0, 'stale'=>1,
				default=>($node['changePause']['active'] ?? false) ? 2 : ($node['inventoryState']==='pending' ? 3 : 4),
			};
			// The browser uses these same ranks, including native pkg version/epoch ordering and deterministic name ties.
			$node['inventoryOrder']=['name'=>$index,'state'=>$attention,'version'=>$versionOrder[$node['version']] ?? count($versions)];
		}
		unset($node);
		self::sort($nodes,'state');
		$view['nodes']=$nodes;
		return $view+['versions'=>$versions];
	}

	private static function sort(array &$nodes,string $key): void {
		usort($nodes,static function(array $a,array $b) use($key): int {
			$order=$key==='seen' ? ($b['lastSeen'] ?? 0)<=>($a['lastSeen'] ?? 0) : $a['inventoryOrder'][$key]<=>$b['inventoryOrder'][$key];
			return $order ?: $a['inventoryOrder']['name']<=>$b['inventoryOrder']['name'];
		});
	}

	public function queryValues(array $query): array {
		if (($query['view'] ?? '') === 'resources') {
			return $this->vault->inspect(static function(array $db) use ($query): array {
				$node = $db['nodes'][$query['node'] ?? ''] ?? null;
				return ['samples'=>$node === null ? [] : ResourceHistory::listing($node,time())];
			});
		}
		$values = $this->values();
		$values['nodes'] = array_values(array_filter($values['nodes'], static function (array $node) use ($query): bool {
			if (isset($query['node']) && $node['node'] !== $query['node']) return false;
			if (isset($query['group']) && !in_array($query['group'], $node['groups'], true)) return false;
			if (isset($query['state']) && $node['inventoryState'] !== $query['state']) return false;
			if (isset($query['version']) && $node['version'] !== $query['version']) return false;
			$search = trim($query['q'] ?? '');
			return $search === '' || stripos(implode(' ', [$node['label'],$node['hostname'],$node['management'],$node['node'],$node['version']]), $search) !== false;
		}));
		if (isset($query['sort']) && in_array($query['sort'],['name','seen','version'],true)) self::sort($values['nodes'],$query['sort']);
		return $values;
	}

	public function execute(string $operation,array $fields,DOMDocument $doc):array {
		throw new \InvalidArgumentException('Fleet dashboard access is read-only.');
	}
}
