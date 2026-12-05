<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use Closure;
use DomainException;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeReplicaVault;
use FreeSense\Fleet\PinnedConnection;
use RuntimeException;

/** Bring each chosen managed firewall's copies up to date with bounded work per run; the next run continues. */
final readonly class ReplicaSync {
	public const int BUDGET = 600;
	public const int REFRESH = 86400;

	/** $request(node, method, body) returns [status, reply] and replaces the pinned TLS client in tests. */
	public function __construct(private ControllerVault $vault, private string $configDir, private ?Closure $request = null, private int $budget = self::BUDGET) {}

	private function send(array $peer, string $node, string $method, ?array $body): array {
		if ($this->request !== null) return ($this->request)($node, $method, $body);
		[$status, $reply] = PinnedConnection::forPeer($this->configDir, $peer['authority'], $peer['fingerprint'])
			->nodeRequest($node, 'managed', $method, NodeCallback::VAULT_PATH, $peer['callback'], $body);
		return [$status, $reply];
	}

	private function blob(string $id): string {
		$name = match (true) {
			str_starts_with($id, 'cfg.') => 'backup-' . substr($id, 4) . '.bin',
			$id === 'ctl.recovery' => 'recovery.env',
			default => ControllerSelfBackup::name((int)substr($id, 9)),
		};
		return $this->vault->read($name, ControllerSelfBackup::LIMIT) ?? throw new RuntimeException('A controller copy source is missing.');
	}

	/** @return array<string,string> */
	private function wanted(array $db, ?array $self): array {
		$blobs = [];
		foreach (array_keys($db['backups'] ?? []) as $archive) {
			$path = $this->vault->directory . '/backup-' . $archive . '.bin';
			if (is_file($path)) $blobs[$archive] = hash_file('sha256', $path);
		}
		$envelope = $this->vault->read('recovery.env', 128);
		return ReplicaPlan::wanted($blobs, $self, $envelope === null ? null : hash('sha256', $envelope));
	}

	private function upload(array $peer, string $node, string $id, int &$budget): string {
		$data = $this->blob($id);
		$sha = hash('sha256', $data);
		[$status, $reply] = $this->send($peer, $node, 'POST', ['op' => 'begin', 'id' => $id, 'bytes' => strlen($data), 'sha256' => $sha]);
		$budget--;
		if ($status === 409) return 'Quota full';
		if ($status !== 200) return $status === 403 ? 'Refused' : 'Unavailable';
		if (($reply->data->values->stored ?? false) === true) return 'Synced';
		$next = is_int($reply->data->values->next ?? null) ? $reply->data->values->next : 0;
		foreach (str_split($data, NodeReplicaVault::CHUNK) as $index => $chunk) {
			if ($index < $next) continue;
			if ($budget <= 0) return 'Partial';
			[$status] = $this->send($peer, $node, 'POST', ['op' => 'chunk', 'id' => $id, 'index' => $index, 'data' => base64_encode($chunk)]);
			$budget--;
			if ($status !== 200) return 'Unavailable';
		}
		[$status] = $this->send($peer, $node, 'POST', ['op' => 'commit', 'id' => $id]);
		$budget--;
		return $status === 200 ? 'Synced' : 'Unavailable';
	}

	private function syncPeer(array $peer, string $node, array $wanted, int &$budget): array {
		[$status, $reply] = $this->send($peer, $node, 'GET', null);
		$budget--;
		if ($status !== 200) return [$status === 403 ? 'Refused' : 'Unavailable', null];
		$values = $reply->data->values ?? null;
		$held = [];
		foreach (get_object_vars($values->items ?? new \stdClass()) as $id => $item) $held[(string)$id] = (string)($item->sha256 ?? '');
		[$send, $remove] = ReplicaPlan::steps($wanted, $held);
		$result = 'Synced';
		foreach ($send as $id) {
			if ($budget <= 0) return ['Partial', $values];
			$result = $this->upload($peer, $node, $id, $budget);
			if ($result !== 'Synced') return [$result, $values];
		}
		foreach ($remove as $id) {
			if ($budget <= 0) return ['Partial', $values];
			[$status] = $this->send($peer, $node, 'POST', ['op' => 'delete', 'id' => $id]);
			$budget--;
			if ($status !== 200) return ['Unavailable', $values];
		}
		return [$result, $values];
	}

	/** @return array{peers:int,synced:int} */
	public function run(int $now): array {
		$self = new ControllerSelfBackup($this->vault);
		$job = $this->vault->transaction(static function (array &$db) use ($now): ?array {
			$peers = ControllerRecovery::peers($db);
			if ($peers === []) return null;
			$claim = [];
			foreach ($peers as $node) $claim[$node] = ControllerKeys::callbackAuthority($db['identity']['prefix'], $db['nodes'][$node]['host']);
			return ['peers' => $claim];
		});
		if ($job === null) return ['peers' => 0, 'synced' => 0];
		$latest = $self->latest();
		if ($latest === null || $latest['created'] < $now - self::REFRESH) $latest = $self->create($now);
		$wantedState = $this->vault->inspect(fn(array $db): array => $this->wanted($db, $latest));
		$budget = $this->budget;
		$synced = 0;
		foreach (array_keys($job['peers']) as $node) {
			if ($budget <= 0) break;
			$peer = $this->vault->inspect(static fn(array $db): ?array => in_array($node, ControllerRecovery::peers($db), true) ? BackupArchive::peer($db, $node) : null);
			if ($peer === null) continue;
			try {
				[$result, $values] = $this->syncPeer($peer, $node, $wantedState, $budget);
			} catch (RuntimeException|\InvalidArgumentException|DomainException) {
				[$result, $values] = ['Unavailable', null];
			}
			$this->vault->transaction(static function (array &$db) use ($node, $result, $values, $now): void {
				if (!isset($db['nodes'][$node])) return;
				$previous = $db['replicaStatus'][$node]['result'] ?? null;
				$db['replicaStatus'][$node] = ['time' => $now, 'result' => $result, 'used' => is_int($values->used ?? null) ? $values->used : null,
					'quota' => is_int($values->quota ?? null) ? $values->quota : null];
				if ($result !== 'Partial' && $result !== $previous) ActivityLog::record($db, 'Controller copies synced', $db['nodes'][$node]['label'], $result, node: $node);
			});
			if ($result === 'Synced') $synced++;
		}
		return ['peers' => count($job['peers']), 'synced' => $synced];
	}
}
