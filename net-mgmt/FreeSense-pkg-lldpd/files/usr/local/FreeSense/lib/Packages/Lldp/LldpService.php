<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** Save and apply have distinct owners. Boot reads only the last successfully applied policy. */
final readonly class LldpService {
	public const string SOCKET = '/var/run/freesense-lldpd/control.socket';
	private string $receipt;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $reconcile;

	public function __construct(?ConfigurationStore $store = null, ?Closure $snapshot = null, ?Closure $observe = null, ?Closure $reconcile = null) {
		$store ??= new ConfigurationStore('/cf/conf/freesense');
		$this->receipt = $store->directory.'/lldp-approved.json';
		$runtime = new LldpRuntime();
		$this->snapshot = $snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe = $observe ?? $runtime->status(...);
		$this->reconcile = $reconcile ?? $runtime->reconcile(...);
	}

	private function approved(): array {
		$bytes = PrivateFile::read($this->receipt,32768);
		if ($bytes === null) return ['revision'=>null,'policy'=>null];
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row)!==['revision','policy']
			|| ($row['revision']===null ? $row['policy']!==null : !is_string($row['revision']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['revision']) || $row['policy']===null)) {
			throw new RuntimeException('The LLDP approval is invalid.');
		}
		$approved = ['revision'=>$row['revision'],'policy'=>$row['policy']===null ? null : LldpPolicy::fromRecord($row['policy'])];
		if (self::bytes($approved) !== $bytes) throw new RuntimeException('The LLDP approval is not canonical.');
		return $approved;
	}

	private static function bytes(array $approved): string {
		return json_encode(['revision'=>$approved['revision'],'policy'=>$approved['policy']?->record()],JSON_THROW_ON_ERROR)."\n";
	}

	public static function identity(LldpPolicy $policy): string {
		return hash('sha256',json_encode($policy->record(),JSON_THROW_ON_ERROR));
	}

	private function requireLive(DOMDocument $doc,?LldpPolicy $policy): void {
		if ($policy?->fields['enable']) $policy->arguments($doc,($this->snapshot)());
	}

	public function status(): array {
		$current = ($this->observe)();
		$approval = $this->approved();
		$approved = $approval['policy'];
		if ($current['running']) {
			if (!$approved?->fields['enable'] || $current['generation'] !== self::identity($approved)) {
				throw new RuntimeException('The LLDP process differs from the approved settings.');
			}
		}
		$state = $current['running'] ? 'running' : ($approved?->fields['enable'] ? 'stopped' : 'disabled');
		return ['running'=>$current['running'],'revision'=>$approval['revision'],'state'=>$state];
	}

	/** Called under the System configuration lock after authorization. */
	public function apply(DOMDocument $doc,string $revision): array {
		if (!hash_equals(LldpPolicy::draft($doc)['revision'],$revision)) throw new DomainException('LLDP settings or interface assignments changed. Refresh and review again.');
		$approved = $this->approved();
		$policy = LldpPolicy::fromDocument($doc);
		$this->requireLive($doc,$policy);
		try {
			($this->reconcile)($policy);
			$bytes = self::bytes(['revision'=>$revision,'policy'=>$policy]);
			if (self::bytes($approved) !== $bytes) PrivateFile::replace($this->receipt,$bytes);
		} catch (Throwable $failure) {
			try {
				if (self::bytes($this->approved()) !== self::bytes($approved)) PrivateFile::replace($this->receipt,self::bytes($approved));
				$this->restore($doc,$approved['policy']);
			}
			catch (Throwable $recovery) { throw new RuntimeException('LLDP could not restore its previously approved operation.',previous:$recovery); }
			throw $failure;
		}
		return $this->status();
	}

	private function restore(DOMDocument $doc,?LldpPolicy $approved): void {
		try { $this->requireLive($doc,$approved); }
		catch (Throwable $failure) {
			($this->reconcile)(null);
			throw $failure;
		}
		($this->reconcile)($approved);
	}

	public function start(DOMDocument $doc): array {
		$this->restore($doc,$this->approved()['policy']);
		return $this->status();
	}

	public function stop(): void { ($this->reconcile)(null); }
}
