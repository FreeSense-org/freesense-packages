<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MulticastBridge;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

final readonly class BridgeService {
	private string $config;
	private string $receipt;
	private string $nativePid;

	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-mcast-bridge'),
		private string $binary = '/usr/local/libexec/freesense/mcast-bridge', private SnapshotCollector $interfaces = new SnapshotCollector()) {
		$this->config = $state->directory . '/active.conf';
		$this->receipt = $state->directory . '/active.json';
		$this->nativePid = $state->directory . '/bridge.pid';
	}

	private function process(array $modes): SupervisedDaemon {
		if (count($modes) !== 2 || !array_is_list($modes) || !is_string($modes[0]) || !is_string($modes[1])) {
			throw new RuntimeException('Invalid recorded multicast querier modes.');
		}
		$policy = new BridgePolicy(false, [], ...$modes);
		return new SupervisedDaemon($this->state, $this->binary,
			['-f', '-s', '-c', $this->config, '-p', $this->nativePid, ...$policy->querierArguments()]);
	}

	private function record(): ?array {
		if (!is_file($this->receipt)) {
			return null;
		}
		$data = json_decode(file_get_contents($this->receipt, length: 513), true);
		if (!is_array($data) || !is_array($data['modes'] ?? null) || !is_string($data['sha256'] ?? null)
			|| !preg_match('/\A[0-9a-f]{64}\z/', $data['sha256'])) {
			throw new RuntimeException('Invalid multicast bridge runtime receipt.');
		}
		return $data;
	}

	private function ready(int $pid): bool {
		clearstatcache(true, $this->nativePid);
		return is_file($this->nativePid) && trim(file_get_contents($this->nativePid, length: 20)) === (string)$pid;
	}

	public function apply(DOMDocument $doc, ChannelCatalog $catalog): void {
		$this->state->exclusive(function () use ($doc, $catalog): void {
			try {
				$policy = $catalog->policy($doc);
				$roles = $policy->roles();
				if (!$roles) {
					$this->stopOwned();
					return;
				}
				$devices = InterfaceBinding::internalDevices($doc, $roles, $this->interfaces->collect(), requireMulticast: true);
				$config = $policy->configuration(array_combine($roles, $devices));
				$next = ['modes' => [$policy->igmp, $policy->mld], 'sha256' => hash('sha256', $config)];
				if ($this->record() === $next && $this->isRunning($next)) {
					return;
				}
				$this->stopOwned();
				PrivateFile::replace($this->config, $config);
				// Persist the exact argv selectors before spawning so interrupted startup can be stopped safely.
				PrivateFile::replace($this->receipt, json_encode($next, JSON_THROW_ON_ERROR));
				$this->process($next['modes'])->start($this->ready(...));
			} catch (Throwable $error) {
				$this->stopOwned();
				throw $error;
			}
		});
	}

	private function isRunning(array $record): bool {
		$pid = $this->process($record['modes'])->pid();
		return $pid !== null && $this->ready($pid) && is_file($this->config)
			&& hash_file('sha256', $this->config) === $record['sha256'];
	}

	public function running(): bool {
		return $this->state->exclusive(function (): bool {
			$record = $this->record();
			return $record !== null && $this->isRunning($record);
		});
	}

	public function stop(): void {
		$this->state->exclusive($this->stopOwned(...));
	}

	private function stopOwned(): void {
		$record = $this->record();
		$this->process($record['modes'] ?? ['quick', 'quick'])->stop();
		foreach ([$this->nativePid, $this->config, $this->receipt] as $path) {
			if (is_file($path) && !unlink($path)) {
				throw new RuntimeException('Cannot clear the stopped multicast bridge state.');
			}
		}
	}
}
