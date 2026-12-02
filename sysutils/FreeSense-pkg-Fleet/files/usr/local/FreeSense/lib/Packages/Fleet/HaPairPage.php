<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use DomainException;
use FreeSense\Fleet\NodeHealth;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Validation\InvalidField;

/** Controller-local pairing and status based on two separate authenticated node observations. */
final readonly class HaPairPage implements PackageQueryPage {
	private ControllerVault $vault;

	public function __construct(?ControllerVault $vault = null) {
		$this->vault = $vault ?? new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function revision(array $db): string {
		$members = array_map(static fn(array $node): string => $node['fingerprint'], $db['nodes']);
		return hash('sha256', json_encode([$members,$db['haPairs'] ?? []], JSON_THROW_ON_ERROR));
	}

	private static function readings(array $member, int $now): ?array {
		if (ControllerPolling::management($member, $now) !== 'Online') return null;
		$health = $member['observation']['health'] ?? null;
		if (!is_array($health) || !is_int($health['at'] ?? null) || $health['at'] < $now - 300 || $health['at'] > $now + 60) return null;
		return NodeHealth::carpBindings($health['carp'] ?? null);
	}

	public static function compare(array $first, array $second, int $now): array {
		$a = self::readings($first, $now);
		$b = self::readings($second, $now);
		$rows = [];
		$states = [];
		foreach (array_keys(($a ?? []) + ($b ?? [])) as $key) {
			$left = $a[$key] ?? null;
			$right = $b[$key] ?? null;
			$state = match (true) {
				$a === null || $b === null => 'Unknown',
				$left === null || $right === null => 'Address mismatch',
				$left === 'unavailable' || $right === 'unavailable' => 'Unknown',
				$left === 'missing' || $right === 'missing' => 'Missing binding',
				$left === 'MASTER' && $right === 'MASTER' => 'Dual masters',
				$left !== 'MASTER' && $right !== 'MASTER' => 'No master',
				$left !== 'BACKUP' && $right !== 'BACKUP' => 'Standby unavailable',
				default => 'Healthy'
			};
			[$vhid,$address] = explode('@', $key, 2);
			$rows[] = ['vhid'=>(int)$vhid, 'address'=>$address, 'left'=>$left, 'right'=>$right, 'state'=>$state];
			$states[$state] = true;
		}
		$summary = $a === null || $b === null ? 'Unknown' : 'No CARP configured';
		foreach (['Dual masters','No master','Address mismatch','Missing binding','Standby unavailable','Unknown','Healthy'] as $candidate) {
			if (isset($states[$candidate])) { $summary = $candidate; break; }
		}
		return ['status'=>$summary, 'addresses'=>$rows,
			'leftAt'=>$first['observation']['health']['at'] ?? null, 'rightAt'=>$second['observation']['health']['at'] ?? null];
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		return $this->vault->inspect(static function(array $db): array {
			$available = [];
			foreach ($db['nodes'] as $id=>$node) $available[$id] = $node['label'];
			$pairs = [];
			foreach ($db['haPairs'] ?? [] as $id=>[$left,$right]) {
				if (!isset($db['nodes'][$left],$db['nodes'][$right])) continue;
				unset($available[$left],$available[$right]);
				$a = $db['nodes'][$left];
				$b = $db['nodes'][$right];
				$pairs[] = ['id'=>$id, 'left'=>$a['label'], 'right'=>$b['label']] + self::compare($a,$b,time());
			}
			return ['revision'=>self::revision($db),'available'=>(object)$available,'pairs'=>$pairs];
		});
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		return $this->vault->transaction(static function(array &$db) use ($operation,$fields): array {
			if (($fields['revision'] ?? null) !== self::revision($db)) throw new DomainException('The HA pairs or enrolled members changed. Reload the page.');
			if ($operation === 'unpair') {
				$id = $fields['id'] ?? '';
				if (!isset($db['haPairs'][$id])) throw new InvalidField('id','Choose a current HA pair.');
				[$left,$right] = $db['haPairs'][$id];
				ActivityLog::record($db, 'HA pair removed', $db['nodes'][$left]['label']);
				unset($db['haPairs'][$id]);
			} elseif ($operation === 'pair') {
				$left = $fields['left'] ?? '';
				$right = $fields['right'] ?? '';
				if (!isset($db['nodes'][$left],$db['nodes'][$right]) || $left === $right) throw new InvalidField('right','Choose two distinct enrolled firewalls.');
				foreach ($db['haPairs'] ?? [] as $pair) {
					if (in_array($left,$pair,true) || in_array($right,$pair,true)) throw new InvalidField('right','A selected firewall already belongs to an HA pair.');
				}
				$db['haPairs'][bin2hex(random_bytes(12))] = [$left,$right];
				ActivityLog::record($db, 'HA pair created', $db['nodes'][$left]['label']);
			} else {
				throw new DomainException('Unknown HA pair operation.');
			}
			return ['saved'=>true];
		});
	}
}
