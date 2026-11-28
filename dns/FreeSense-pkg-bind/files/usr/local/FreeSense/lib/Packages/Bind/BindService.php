<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\ListenerAddresses;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** Commit the checked catalog only after the native authoritative server owns the complete listener set. */
final readonly class BindService {
	private string $approval;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $change;

	public function __construct(?ConfigurationStore $store = null, ?Closure $snapshot = null, ?Closure $observe = null, ?Closure $change = null) {
		$store ??= new ConfigurationStore('/cf/conf/freesense');
		$this->approval = $store->directory . '/bind-approved.json';
		$runtime = new BindRuntime();
		$this->snapshot = $snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe = $observe ?? $runtime->observed(...);
		$this->change = $change ?? $runtime->reconcile(...);
	}

	private static function bytes(?string $revision, ?BindPolicy $policy): string {
		return json_encode(['revision'=>$revision,'policy'=>$policy?->record()],JSON_THROW_ON_ERROR) . "\n";
	}

	private function confirmed(): array {
		$bytes = PrivateFile::read($this->approval, 1048576);
		if ($bytes === null) return [null,null];
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['revision','policy'] || !is_string($row['revision'])
			|| !preg_match('/\A[0-9a-f]{64}\z/',$row['revision'])) throw new RuntimeException('Invalid BIND approval.');
		$policy = BindPolicy::fromRecord($row['policy']);
		if ($bytes !== self::bytes($row['revision'],$policy)) throw new RuntimeException('Noncanonical BIND approval.');
		return [$row['revision'],$policy];
	}

	private function requireReady(DOMDocument $doc, ?BindPolicy $policy): void {
		if (!$policy?->general['enabled']) return;
		$policy->requireBindings($doc);
		ListenerAddresses::requireReady(($this->snapshot)(),$policy->listeners,'BIND');
	}

	private function active(DOMDocument $doc, ?BindPolicy $policy): bool {
		if (!$policy?->general['enabled']) return false;
		try {
			$this->requireReady($doc,$policy);
			return ($this->observe)($policy);
		} catch (Throwable) { return false; }
	}

	private function recover(DOMDocument $doc, ?BindPolicy $policy): void {
		try {
			$this->requireReady($doc,$policy);
			($this->change)($policy);
		} catch (Throwable $failure) {
			if (!$this->active($doc,$policy)) ($this->change)(null);
			throw $failure;
		}
	}

	public function apply(DOMDocument $doc, string $revision): array {
		if (!hash_equals(Settings::snapshot($doc)['revision'],$revision)) throw new DomainException('BIND settings or listener assignments changed. Refresh before applying.');
		$desired = BindPolicy::fromDocument($doc);
		$this->requireReady($doc,$desired);
		[$priorRevision,$prior] = $this->confirmed();
		$priorBytes = $priorRevision === null ? null : self::bytes($priorRevision,$prior);
		$nextBytes = self::bytes($revision,$desired);
		try {
			($this->change)($desired);
			if ($priorBytes !== $nextBytes) PrivateFile::replace($this->approval,$nextBytes);
			return $this->status();
		} catch (Throwable $failure) {
			try {
				if (PrivateFile::read($this->approval,1048576) !== $priorBytes) {
					if ($priorBytes !== null) PrivateFile::replace($this->approval,$priorBytes);
					elseif (!unlink($this->approval)) throw new RuntimeException('Cannot withdraw the unconfirmed BIND approval.');
				}
				if (!$this->active($doc,$prior)) $this->recover($doc,$prior);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous BIND approval could not be restored.',previous:$recovery);
			}
			throw $failure;
		}
	}

	public function status(): array {
		[$revision,$policy] = $this->confirmed();
		$running = ($this->observe)($policy);
		$listeners = $zones = [];
		if ($running) {
			foreach ($policy->listeners as $row) $listeners[] = $row + ['port'=>$policy->general['port']];
			foreach ($policy->zones as $zone) {
				if ($zone['enabled']) $zones[] = array_intersect_key($zone,array_flip(['id','name','serial','views']));
			}
		}
		return ['running'=>$running,'state'=>$running?'running':($policy?->general['enabled']?'stopped':'disabled'),
			'revision'=>$revision,'listeners'=>$listeners,'zones'=>$zones];
	}

	public function start(DOMDocument $doc): array {
		[, $policy] = $this->confirmed();
		$this->recover($doc,$policy);
		return $this->status();
	}

	public function stop(): void { ($this->change)(null); }
}
