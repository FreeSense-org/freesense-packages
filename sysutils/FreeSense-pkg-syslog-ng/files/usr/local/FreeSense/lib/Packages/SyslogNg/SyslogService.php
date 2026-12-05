<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\RawGate;
use FreeSense\Network\ListenerAddresses;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** Approve packet reception independently from edits to the package draft. */
final readonly class SyslogService {
	private string $receipt;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $observeSet;
	private Closure $change;
	private TlsMaterial $material;
	private RawGate $gate;

	public function __construct(?ConfigurationStore $store=null, ?Closure $snapshot=null, ?Closure $observe=null, ?Closure $change=null, ?Closure $observeSet=null, ?RawGate $gate=null) {
		$this->gate = $gate ?? Raw::gate();
		$store ??= new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->receipt = $store->directory.'/syslog-ng-approved.json';
		$this->material = new TlsMaterial();
		$runtime = new SyslogRuntime();
		$this->snapshot = $snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe = $observe ?? $runtime->observed(...);
		$this->observeSet = $observeSet ?? $runtime->observedSet(...);
		$this->change = $change ?? $runtime->reconcile(...);
	}

	private static function bytes(string $revision, SyslogPolicy $policy): string {
		return json_encode(['revision'=>$revision,'policy'=>$policy->record()],JSON_THROW_ON_ERROR)."\n";
	}

	/** The policy as it runs: its custom objects count only while a holder confirmed exactly this content. */
	private function effective(SyslogPolicy $policy): SyslogPolicy {
		return $policy->withObjectsConfirmed($this->gate->trusted(Raw::items($policy->settings['objects'])));
	}

	private function confirmed(): array {
		$bytes = PrivateFile::read($this->receipt,262144);
		if ($bytes === null) return [null,null,null];
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['revision','policy'] || !is_string($row['revision'])
			|| !preg_match('/\A[0-9a-f]{64}\z/',$row['revision'])) throw new RuntimeException('Invalid receiver approval.');
		$policy = SyslogPolicy::fromRecord($row['policy']);
		if ($bytes !== self::bytes($row['revision'],$policy)) throw new RuntimeException('Noncanonical receiver approval.');
		return [$bytes,$row['revision'],$this->effective($policy)];
	}

	public function approvedPolicy(): ?SyslogPolicy { return $this->confirmed()[2]; }
	public function approvedLog(): ?array { return ($this->observe)($this->approvedPolicy()); }

	public function approvedLogSet(): ?array { return ($this->observeSet)($this->approvedPolicy()); }

	private function ready(DOMDocument $doc, ?SyslogPolicy $policy): void {
		if (!$policy?->settings['enabled']) return;
		$policy->requireBindings($doc);
		ListenerAddresses::requireReady(($this->snapshot)(),$policy->listeners,'Syslog-ng');
	}

	private function active(DOMDocument $doc, ?SyslogPolicy $approved): bool {
		if (!$approved?->settings['enabled']) return false;
		try { $this->ready($doc,$approved); return ($this->observe)($approved) !== null; }
		catch (Throwable) { return false; }
	}

	private function restore(DOMDocument $doc, ?SyslogPolicy $approved): void {
		try {
			$this->ready($doc,$approved);
			($this->change)($approved,$this->material->files($approved,$doc));
		} catch (Throwable $failure) {
			if (!$this->active($doc,$approved)) ($this->change)(null);
			throw $failure;
		}
	}

	public function apply(DOMDocument $doc, string $revision): array {
		$desired = $this->effective(SyslogPolicy::fromDocument($doc));
		if (!hash_equals($desired->snapshot(SyslogPolicy::choices($doc))['revision'],$revision)) throw new DomainException(
			'The receiver draft or interface assignments changed. Reload before applying.');
		$this->ready($doc,$desired);
		[$previous,,$approved] = $this->confirmed();
		$proposed = self::bytes($revision,$desired);
		try {
			($this->change)($desired,$this->material->files($desired,$doc));
			if ((($this->observe)($desired) !== null) !== $desired->settings['enabled']) throw new RuntimeException('The owned syslog receiver did not reach its approved state.');
			if ($previous !== $proposed) PrivateFile::replace($this->receipt,$proposed);
			return $this->status();
		} catch (Throwable $failure) {
			try {
				if (PrivateFile::read($this->receipt,262144) !== $previous) {
					if ($previous !== null) PrivateFile::replace($this->receipt,$previous);
					elseif (!unlink($this->receipt)) throw new RuntimeException('Cannot withdraw the unconfirmed syslog receiver.');
				}
				if (!$this->active($doc,$approved)) $this->restore($doc,$approved);
			} catch (Throwable $recovery) {
				throw new RuntimeException('Cannot restore the previously approved syslog receiver.',previous:$recovery);
			}
			throw $failure;
		}
	}

	public function status(): array {
		[, $revision,$policy] = $this->confirmed();
		$running = ($this->observe)($policy) !== null;
		$listeners = [];
		if ($running) foreach ($policy->listeners as $row) $listeners[] = $row + ['protocol'=>$policy->settings['protocol'],'port'=>$policy->settings['port']];
		return ['state'=>$running?'running':($policy?->settings['enabled']?'stopped':'disabled'),'running'=>$running,'revision'=>$revision,'listeners'=>$listeners];
	}

	public function start(DOMDocument $doc): array {
		$this->restore($doc,$this->approvedPolicy());
		return $this->status();
	}

	public function stop(): void { ($this->change)(null); }

	public function rotate(DOMDocument $doc, bool $force=false): void {
		$policy = $this->approvedPolicy();
		if (!$policy?->settings['enabled']) return;
		$this->ready($doc,$policy);
		(new SyslogRuntime())->rotate($policy,$force);
	}
}
