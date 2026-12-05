<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\RawGate;
use FreeSense\Network\ListenerAddresses;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** The package router and CLI hold the System configuration lock across the native change and approval. */
final readonly class ProxyService {
	private string $file;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $change;
	private ProxyMaterial $material;
	private RawGate $gate;

	public function __construct(private ConfigurationStore $store, ?Closure $snapshot = null, ?Closure $observe = null, ?Closure $change = null, ?RawGate $gate = null) {
		$this->gate = $gate ?? Raw::gate();
		$this->file = $store->directory.'/zabbix-proxy-approved.json';
		$this->material = new ProxyMaterial($store);
		$runtime = new ProxyRuntime();
		$this->snapshot = $snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe = $observe ?? $runtime->observed(...);
		$this->change = $change ?? $runtime->reconcile(...);
	}

	private static function bytes(string $revision, ProxyPolicy $policy): string {
		return json_encode(['revision'=>$revision,'policy'=>$policy->record()],JSON_THROW_ON_ERROR)."\n";
	}

	private function confirmed(): array {
		$bytes = PrivateFile::read($this->file,65536);
		if ($bytes === null) return [null,null,null];
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['revision','policy'] || !is_string($row['revision'])
			|| !preg_match('/\A[0-9a-f]{64}\z/',$row['revision'])) throw new RuntimeException('Invalid Zabbix Proxy approval.');
		$policy = ProxyPolicy::fromRecord($row['policy']);
		if ($bytes !== self::bytes($row['revision'],$policy)) throw new RuntimeException('Noncanonical Zabbix Proxy approval.');
		return [$bytes,$row['revision'],$policy];
	}

	private function ready(DOMDocument $doc, ?ProxyPolicy $policy): void {
		if (!$policy?->settings['enabled']) return;
		$policy->requireBindings($doc);
		ListenerAddresses::requireReady(($this->snapshot)(),$policy->listeners,'Zabbix');
	}

	/** The policy as the daemon sees it: raw content only while a holder confirmed exactly that content. */
	private function effective(?ProxyPolicy $policy): ?ProxyPolicy { return $policy?->trusting($this->gate); }

	private function reconcile(DOMDocument $doc, ?ProxyPolicy $policy): void {
		$policy = $this->effective($policy);
		$this->ready($doc,$policy);
		($this->change)($policy,$policy?->settings['enabled'] ? $this->material->files($policy,$doc) : []);
		if (($this->observe)($policy) !== ($policy?->settings['enabled'] ?? false)) throw new RuntimeException('The Zabbix proxy did not reach the approved state.');
	}

	private function restore(DOMDocument $doc, ?ProxyPolicy $prior): void {
		try { $this->reconcile($doc,$prior); }
		catch (Throwable $failure) {
			($this->change)(null);
			throw $failure;
		}
	}

	public function apply(DOMDocument $doc, string $revision): array {
		if ($revision !== Settings::snapshot($doc)['revision']) throw new DomainException('Zabbix settings or interface assignments changed. Reload before applying.');
		$desired = ProxyPolicy::fromDocument($doc);
		[$oldBytes,,$prior] = $this->confirmed();
		$newBytes = self::bytes($revision,$desired);
		try {
			$this->reconcile($doc,$desired);
			if ($newBytes !== $oldBytes) PrivateFile::replace($this->file,$newBytes);
		} catch (Throwable $cause) {
			try {
				if (PrivateFile::read($this->file,65536) !== $oldBytes) {
					if ($oldBytes !== null) PrivateFile::replace($this->file,$oldBytes);
					elseif (!unlink($this->file)) throw new RuntimeException('Cannot withdraw the incomplete Zabbix proxy approval.');
				}
				$this->restore($doc,$prior);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous Zabbix proxy could not be restored.',previous:$recovery);
			}
			throw $cause;
		}
		return $this->status($doc);
	}

	public function status(?DOMDocument $doc = null): array {
		[,$revision,$policy] = $this->confirmed();
		$running = ($this->observe)($this->effective($policy));
		if ($running) $this->ready($doc ?? $this->store->document(),$policy);
		return ['running'=>$running,'state'=>$running ? 'running' : (($policy?->settings['enabled'] ?? false) ? 'stopped' : 'disabled'),
			'revision'=>$revision,'listeners'=>$running ? $policy->listeners : []];
	}

	public function start(DOMDocument $doc): array {
		try {
			[,,$prior] = $this->confirmed();
		} catch (Throwable $failure) {
			($this->change)(null);
			throw $failure;
		}
		$this->restore($doc,$prior);
		return $this->status($doc);
	}

	public function stop(): void { ($this->change)(null); }
}
