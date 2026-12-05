<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Telegraf;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\RawGate;
use RuntimeException;
use Throwable;

/** Apply, boot and compensation operate only on endpoint-scoped immutable telemetry records. */
final readonly class TelegrafService {
	private string $file;
	private Closure $observe;
	private Closure $change;

	public function __construct(?ConfigurationStore $store = null, ?Closure $observe = null, ?Closure $change = null, ?RawGate $gate = null) {
		$store ??= new ConfigurationStore('/cf/conf/freesense');
		$this->file = $store->directory . '/telegraf-approved.json';
		$runtime = new TelegrafRuntime($store,$gate);
		$this->observe = $observe ?? $runtime->observe(...);
		$this->change = $change ?? $runtime->reconcile(...);
	}

	private static function bytes(string $revision, TelegrafPolicy $policy): string {
		return json_encode(['revision'=>$revision,'policy'=>$policy->record()],JSON_THROW_ON_ERROR) . "\n";
	}

	private function confirmed(): array {
		$bytes = PrivateFile::read($this->file,65536);
		if ($bytes === null) return [null,null,null];
		$data = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($data) || array_keys($data) !== ['revision','policy'] || !is_string($data['revision'])
			|| !preg_match('/\A[0-9a-f]{64}\z/',$data['revision'])) throw new RuntimeException('Invalid telemetry approval.');
		$policy = TelegrafPolicy::fromRecord($data['policy']);
		if ($bytes !== self::bytes($data['revision'],$policy)) throw new RuntimeException('Noncanonical telemetry approval.');
		return [$bytes,$data['revision'],$policy];
	}

	private function restore(DOMDocument $doc, ?TelegrafPolicy $policy): void {
		try {
			$policy?->requireHostname($doc);
			($this->change)($policy);
		} catch (Throwable $failure) {
			($this->change)(null);
			throw $failure;
		}
	}

	public function apply(DOMDocument $doc, string $revision): array {
		$policy = TelegrafPolicy::fromDocument($doc);
		if (!hash_equals($policy->snapshot($doc)['revision'],$revision)) throw new DomainException('Telemetry settings changed. Refresh before applying.');
		$policy->requireHostname($doc);
		[$previous,, $approved] = $this->confirmed();
		$after = self::bytes($revision,$policy);
		try {
			($this->change)($policy);
			if (($this->observe)($policy) !== $policy->record()['enabled']) throw new RuntimeException('The telemetry worker did not reach the approved process state.');
			if ($after !== $previous) PrivateFile::replace($this->file,$after);
		} catch (Throwable $failure) {
			try {
				if (PrivateFile::read($this->file,65536) !== $previous) {
					if ($previous !== null) PrivateFile::replace($this->file,$previous);
					elseif (!unlink($this->file)) throw new RuntimeException('Cannot withdraw the unsuccessful telemetry approval.');
				}
				$intact = false;
				try {
					$approved?->requireHostname($doc);
					$intact = $approved?->record()['enabled'] && ($this->observe)($approved);
				} catch (Throwable) {}
				if (!$intact) $this->restore($doc,$approved);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous telemetry approval could not be restored.',previous:$recovery);
			}
			throw $failure;
		}
		return $this->status();
	}

	public function status(): array {
		[, $revision,$approved] = $this->confirmed();
		$running = ($this->observe)($approved);
		$settings = $approved?->record();
		return ['running'=>$running,'state'=>$running?'running':(($settings['enabled'] ?? false)?'stopped':'disabled'),
			'revision'=>$revision,'inputs'=>$running?TelegrafConfiguration::inputs($approved):[],
			'output'=>$running?['type'=>$settings['output'],'transport'=>$settings['transport'],'host'=>$settings['host'],'port'=>$settings['port']]:null];
	}

	public function start(DOMDocument $doc): array {
		[,,$approved] = $this->confirmed();
		$this->restore($doc,$approved);
		return $this->status();
	}

	public function stop(): void { ($this->change)(null); }
}
