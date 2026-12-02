<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeHealth;
use FreeSense\Fleet\NodeUpdateInventory;
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Validation\TextFormat;

/** Claim one bounded poll at a time; the vault lock is released during TLS and HTTP. */
final readonly class ControllerPolling {
	public function __construct(private ControllerVault $vault, private string $configDir, private ?Closure $request = null) {}

	public static function management(array $node, int $now): string {
		if (!isset($node['lastPoll'])) return 'Transport pending';
		if ($node['lastPoll'] < $now - 300) return 'Status stale';
		return ($node['lastSeen'] ?? 0) === $node['lastPoll'] ? 'Online' : 'Unreachable';
	}

	private function claim(int $now): ?array {
		return $this->vault->transaction(static function (array &$db) use ($now): ?array {
			$selected = null;
			$oldest = PHP_INT_MAX;
			foreach ($db['nodes'] as $id=>$row) {
				$last = max($row['lastPoll'] ?? 0, $row['lastScan'] ?? 0);
				if (($row['claimUntil'] ?? 0) > $now || $last > $now - 55 || $last >= $oldest) continue;
				$selected = $id;
				$oldest = $last;
			}
			if ($selected === null) return null;
			$row = &$db['nodes'][$selected];
			$row['claim'] = bin2hex(random_bytes(12));
			$row['claimUntil'] = $now + 30;
			return ['node'=>$selected,'authority'=>ControllerKeys::callbackAuthority($db['identity']['prefix'], $row['host']),
				'fingerprint'=>$row['fingerprint'],'callback'=>$row['callback'],'claim'=>$row['claim'],'role'=>$row['role'] ?? 'monitor'];
		});
	}

	public function one(int $now, bool $overlay = true): bool {
		$target = $this->claim($now);
		if ($target === null) return false;
		$observation = null;
		$attempted = true;
		try {
			$connection = PinnedConnection::forPeer($this->configDir, $target['authority'], $target['fingerprint']);
			$attempted = $overlay || $connection->method !== 'wireguard';
			if ($attempted) {
				[$status, $reply, $path] = $this->request === null
					? $connection->nodeRequest($target['node'],$target['role'],'GET',NodeCallback::PATH,$target['callback'],null,$overlay)
					: [...($this->request)($target),$connection->method];
				if ($status === 200) {
					$observation = self::heartbeat($reply->data->values ?? null, $target, $path, $now);
					if ($observation !== null) $observation['fallback'] = $path !== $connection->method;
				}
			}
		} catch (\RuntimeException|\InvalidArgumentException|\DomainException) {
			// A TLS, HTTP or configuration error marks this attempt unreachable.
		}
		$this->vault->transaction(static function (array &$db) use ($now, $target, $observation, $attempted): void {
			$id = $target['node'];
			if (!isset($db['nodes'][$id]) || ($db['nodes'][$id]['claim'] ?? null) !== $target['claim']) return;
			$row = &$db['nodes'][$id];
			unset($row['claim'],$row['claimUntil']);
			if ($row['fingerprint'] !== $target['fingerprint'] || $row['callback'] !== $target['callback'] || ($row['role'] ?? 'monitor') !== $target['role']) return;
			$row['lastScan'] = $now;
			if (!$attempted) return;
			$hadPoll = isset($row['lastPoll']);
			$wasOnline = $hadPoll && ($row['lastSeen'] ?? null) === $row['lastPoll'];
			if ($observation === null && (!$hadPoll || $wasOnline)) {
				ActivityLog::record($db, 'Connection lost', $row['label'], 'Unavailable',node:$id);
			} elseif ($observation !== null && $hadPoll && !$wasOnline) {
				ActivityLog::record($db, 'Connection recovered', $row['label'],node:$id);
			}
			$row['lastPoll'] = $now;
			// Each half-hour records the last completed probe. Missing buckets have no observation.
			$bucket = intdiv($now, 1800);
			$row['pulse'] = array_filter($row['pulse'] ?? [], static fn(int $key): bool =>
				$key > $bucket - 48 && $key <= $bucket, ARRAY_FILTER_USE_KEY);
			$row['pulse'][$bucket] = $observation !== null;
			ResourceHistory::observe($row,$observation['health'] ?? null,$now);
			if ($observation !== null) {
				$pause=$observation['changePause'];
				if ($pause!==null) {
					$previous=$row['lastChangePauseActive'] ?? null;
					if ($pause['active'] && $previous!==true) ActivityLog::record($db,'Controller changes suspended',$row['label'],'Suspended',node:$id);
					elseif (!$pause['active'] && $previous===true) ActivityLog::record($db,'Controller changes resumed',$row['label'],node:$id);
					$row['lastChangePauseActive']=$pause['active'];
				}
				$row['lastSeen'] = $now;
				$row['observation'] = $observation;
				$row['lastPath'] = $observation['path'];
			}
		});
		return true;
	}

	private static function heartbeat(mixed $values, array $target, string $path, int $now): ?array {
		if (!is_object($values) || ($values->node ?? null) !== $target['node'] || ($values->role ?? null) !== $target['role']) return null;
		if (!is_string($values->hostname ?? null) || ($values->hostname !== '' && !TextFormat::Hostname->accepts($values->hostname))
			|| !is_string($values->version ?? null) || strlen($values->version) > 128 || !preg_match('/\A[\x20-\x7e]*\z/', $values->version)
			|| !is_string($values->revision ?? null) || !preg_match('/\A[0-9a-f]{64}\z/', $values->revision)) return null;
		$pause=$values->changePause ?? null;
		$changePause=null;
		if ($target['role']==='managed' && is_object($pause) && is_bool($pause->active ?? null) && property_exists($pause,'until')
			&& ($pause->until===null || ($pause->active && is_int($pause->until) && $pause->until>0 && $pause->until<=253402300799))) {
			$changePause=['active'=>$pause->active,'until'=>$pause->until];
		}
		return [
			'changePause'=>$changePause,
			'hostname'=>$values->hostname, 'version'=>$values->version, 'revision'=>$values->revision, 'path'=>$path,
			'health'=>is_object($values->health ?? null) ? NodeHealth::sample(get_object_vars($values->health), $now) : null,
			'sshKeyOnly'=>is_bool($values->sshKeyOnly ?? null) ? $values->sshKeyOnly : null,
			'updates'=>is_object($values->updates ?? null) ? NodeUpdateInventory::sample(get_object_vars($values->updates), $now) : null
		];
	}
}
