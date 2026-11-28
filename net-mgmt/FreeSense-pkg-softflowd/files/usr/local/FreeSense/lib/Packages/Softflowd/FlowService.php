<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Softflowd;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** Approve all capture workers together. The calling management or boot entry point holds the configuration lock. */
final readonly class FlowService {
	private string $receipt;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $reconcile;

	public function __construct(?ConfigurationStore $store=null,?Closure $snapshot=null,?Closure $observe=null,?Closure $reconcile=null) {
		$store ??= new ConfigurationStore('/cf/conf/freesense');
		$this->receipt=$store->directory.'/softflowd-approved.json';
		$runtime=new FlowRuntime();
		$this->snapshot=$snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe=$observe ?? $runtime->status(...);
		$this->reconcile=$reconcile ?? $runtime->reconcile(...);
	}

	private function approved(): array {
		$bytes=PrivateFile::read($this->receipt,32768);
		if ($bytes===null) return ['revision'=>null,'policy'=>null];
		$row=json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row)!==['revision','policy']
			|| ($row['revision']===null ? $row['policy']!==null : !is_string($row['revision']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['revision']) || $row['policy']===null)) {
			throw new RuntimeException('The softflowd approval is invalid.');
		}
		$approval=['revision'=>$row['revision'],'policy'=>$row['policy']===null?null:FlowPolicy::fromRecord($row['policy'])];
		if (self::bytes($approval)!==$bytes) throw new RuntimeException('The softflowd approval is not canonical.');
		return $approval;
	}

	private static function bytes(array $approval): string {
		return json_encode(['revision'=>$approval['revision'],'policy'=>$approval['policy']?->record()],JSON_THROW_ON_ERROR)."\n";
	}

	private function requireLinks(DOMDocument $doc,?FlowPolicy $policy): void {
		if (!$policy?->fields['enabled']) return;
		$policy->requireBindings($doc);
		$devices=($this->snapshot)()->devices;
		foreach ($policy->bindings as $device) InterfaceBinding::requireLinkFlags($devices,$device);
	}

	public function status(): array {
		$approval=$this->approved();
		$workers=($this->observe)($approval['policy']);
		$state=$workers ? 'running' : ($approval['policy']?->fields['enabled'] ? 'stopped' : 'disabled');
		return ['running'=>(bool)$workers,'state'=>$state,'revision'=>$approval['revision'],'workers'=>$workers];
	}

	private function restore(DOMDocument $doc,?FlowPolicy $policy): void {
		try { $this->requireLinks($doc,$policy); }
		catch (Throwable $failure) {
			($this->reconcile)(null);
			throw $failure;
		}
		($this->reconcile)($policy);
	}

	/** A preflight collision can leave every previous worker intact. Preserve its flows and report the actual refusal. */
	private function stillRunning(DOMDocument $doc,?FlowPolicy $policy): bool {
		if (!$policy?->fields['enabled']) return false;
		try {
			$this->requireLinks($doc,$policy);
			// The observer checks the complete previous argv, role, device, control owner and BPF capture.
			return count(($this->observe)($policy))===count($policy->bindings);
		} catch (Throwable) { return false; }
	}

	public function apply(DOMDocument $doc,string $revision): array {
		if (!hash_equals(Settings::snapshot($doc)['revision'],$revision)) throw new DomainException('The flow export settings or interface list changed. Refresh and review again.');
		$policy=FlowPolicy::fromDocument($doc);
		$this->requireLinks($doc,$policy);
		$before=$this->approved();
		$after=['revision'=>$revision,'policy'=>$policy];
		try {
			($this->reconcile)($policy);
			if (self::bytes($before)!==self::bytes($after)) PrivateFile::replace($this->receipt,self::bytes($after));
		} catch (Throwable $failure) {
			try {
				if (self::bytes($this->approved())!==self::bytes($before)) PrivateFile::replace($this->receipt,self::bytes($before));
				if (!$this->stillRunning($doc,$before['policy'])) $this->restore($doc,$before['policy']);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previously approved flow exporters could not all be restored.',previous:$recovery);
			}
			throw $failure;
		}
		return $this->status();
	}

	public function start(DOMDocument $doc): array {
		$this->restore($doc,$this->approved()['policy']);
		return $this->status();
	}

	public function stop(): void { ($this->reconcile)(null); }
}
