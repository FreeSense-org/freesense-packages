<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\ListenerAddresses;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\Certificates\ServerChain;
use RuntimeException;
use Throwable;

/** The package router and CLI hold the System configuration lock across the native change and approval. */
final readonly class NtopngService {
	private string $file;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $change;
	private NtopngSecrets $secrets;
	private NtopngRuntime $runtime;

	public function __construct(private ConfigurationStore $store, ?Closure $snapshot = null, ?Closure $observe = null, ?Closure $change = null,
		private ?Closure $geoip = null, ?NtopngRuntime $runtime = null) {
		$this->file = $store->directory.'/ntopng-approved.json';
		$this->secrets = new NtopngSecrets($store);
		$this->runtime = $runtime ?? new NtopngRuntime($this->secrets);
		$this->snapshot = $snapshot ?? (new SnapshotCollector())->collect(...);
		$this->observe = $observe ?? $this->runtime->observed(...);
		$this->change = $change ?? $this->runtime->reconcile(...);
	}

	private static function bytes(string $revision, NtopngPolicy $policy): string {
		return json_encode(['revision'=>$revision,'policy'=>$policy->record()],JSON_THROW_ON_ERROR)."\n";
	}

	private function confirmed(): array {
		$bytes = PrivateFile::read($this->file,65536);
		if ($bytes === null) return [null,null,null];
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['revision','policy'] || !is_string($row['revision'])
			|| !preg_match('/\A[0-9a-f]{64}\z/',$row['revision'])) throw new RuntimeException('Invalid ntopng approval.');
		$policy = NtopngPolicy::fromRecord($row['policy']);
		if ($bytes !== self::bytes($row['revision'],$policy)) throw new RuntimeException('Noncanonical ntopng approval.');
		return [$bytes,$row['revision'],$policy];
	}

	/** The WebUI certificate chain and key, null when the WebUI uses its built-in certificate. */
	private static function certificate(DOMDocument $doc): ?string {
		$reference = ServerChain::webUiReference($doc);
		$chain = $reference === '' ? null : ServerChain::find($doc,$reference);
		return $chain === null ? null : rtrim($chain['crt'])."\n".$chain['key'];
	}

	private function ready(DOMDocument $doc, ?NtopngPolicy $policy): void {
		if (!$policy?->settings['enabled']) return;
		$policy->requireBindings($doc);
		if ($policy->listeners !== []) ListenerAddresses::requireReady(($this->snapshot)(),$policy->listeners,'ntopng');
	}

	private function reconcile(DOMDocument $doc, ?NtopngPolicy $policy): void {
		$this->ready($doc,$policy);
		$certificate = $policy?->settings['enabled'] ? self::certificate($doc) : null;
		($this->change)($policy,$certificate);
		if (($this->observe)($policy,$certificate) !== ($policy?->settings['enabled'] ?? false)) throw new RuntimeException('ntopng did not reach the approved state.');
	}

	private function restore(DOMDocument $doc, ?NtopngPolicy $prior): void {
		try { $this->reconcile($doc,$prior); }
		catch (Throwable $failure) {
			($this->change)(null,null);
			throw $failure;
		}
	}

	public function apply(DOMDocument $doc, string $revision): array {
		if ($revision !== NtopngPolicy::fromDocument($doc)->snapshot($doc)['revision']) throw new DomainException('ntopng settings or interface assignments changed. Reload before applying.');
		$desired = NtopngPolicy::fromDocument($doc);
		[$oldBytes,,$prior] = $this->confirmed();
		$newBytes = self::bytes($revision,$desired);
		try {
			$this->reconcile($doc,$desired);
			if ($newBytes !== $oldBytes) PrivateFile::replace($this->file,$newBytes);
		} catch (Throwable $cause) {
			try {
				if (PrivateFile::read($this->file,65536) !== $oldBytes) {
					if ($oldBytes !== null) PrivateFile::replace($this->file,$oldBytes);
					elseif (!unlink($this->file)) throw new RuntimeException('Cannot withdraw the incomplete ntopng approval.');
				}
				$this->restore($doc,$prior);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous ntopng service could not be restored.',previous:$recovery);
			}
			throw $cause;
		}
		return $this->status($doc);
	}

	public function status(?DOMDocument $doc = null): array {
		$doc ??= $this->store->document();
		[,$revision,$policy] = $this->confirmed();
		$certificate = $policy?->settings['enabled'] ? self::certificate($doc) : null;
		$running = ($this->observe)($policy,$certificate);
		return ['running'=>$running,'state'=>$running ? 'running' : (($policy?->settings['enabled'] ?? false) ? 'stopped' : 'disabled'),
			'revision'=>$revision,'listeners'=>$running ? $policy->listeners : [],'address'=>$running ? NtopngConfiguration::listen($policy) : null];
	}

	public function start(DOMDocument $doc): array {
		try {
			[,,$prior] = $this->confirmed();
		} catch (Throwable $failure) {
			($this->change)(null,null);
			throw $failure;
		}
		$this->restore($doc,$prior);
		return $this->status($doc);
	}

	public function stop(): void { ($this->change)(null,null); }

	/** The approved service with the traffic data removed, restarted afterwards when it was running. */
	public function deleteData(DOMDocument $doc): array {
		[,,$prior] = $this->confirmed();
		$this->runtime->deleteData();
		$this->restore($doc,$prior);
		return $this->status($doc);
	}

	public function reset(DOMDocument $doc): array {
		[,,$prior] = $this->confirmed();
		$this->runtime->reset();
		$this->restore($doc,$prior);
		return $this->status($doc);
	}

	/** Download the GeoLite2 databases with the saved account and restart the approved service to load them. */
	public function updateGeoIp(DOMDocument $doc): array {
		$policy = NtopngPolicy::fromDocument($doc);
		if ($policy->settings['maxmindAccount'] === '' || $policy->settings['maxmindKeyRef'] === '') {
			throw new DomainException('To download MaxMind GeoIP data, save a GeoLite2 account ID and license key first.');
		}
		$update = $this->geoip ?? (new NtopngGeoIp($this->store->directory.'/ntopng-geoip'))->update(...);
		$update($policy->settings['maxmindAccount'],$this->secrets->read($policy->settings['maxmindKeyRef'],'key'));
		[,,$prior] = $this->confirmed();
		if ($prior?->settings['enabled']) {
			($this->change)(null,null);
			$this->restore($doc,$prior);
		}
		return $this->status($doc);
	}

	/** Removal of the package: stop the service and, unless the data is kept, delete it and the stored secrets. */
	public function uninstall(DOMDocument $doc): void {
		$keep = NtopngPolicy::fromDocument($doc)->settings['keepData'];
		$this->stop();
		if (!$keep) {
			NtopngRuntime::removeTree(NtopngConfiguration::DATA_DIR,static fn(string $name): bool => true,true);
			$this->secrets->purge();
		}
	}
}
