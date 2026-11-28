<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Avahi;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\MdnsSockets;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Packages\MdnsBridge\BridgeService;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

final readonly class AvahiService {
	private SupervisedDaemon $process;
	private string $config;
	private string $receipt;

	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-avahi'),
		private SnapshotCollector $interfaces = new SnapshotCollector()) {
		$this->config = $state->directory . '/active.conf';
		$this->receipt = $state->directory . '/active.json';
		$this->process = new SupervisedDaemon($state, '/usr/local/sbin/avahi-daemon', ['--no-proc-title', '--syslog', '-f', $this->config], selfDropUser: 'avahi');
	}

	public function apply(DOMDocument $doc, AvahiPolicy $policy): void {
		$this->state->exclusive(function () use ($doc, $policy): void {
			try {
				if (!$policy->fields['enabled']) {
					$this->stopOwned();
					return;
				}
				$policy->requireBindings($doc);
				if ($policy->fields['reflection'] && is_dir('/var/run/freesense-mdns-bridge') && class_exists(BridgeService::class) && (new BridgeService())->running()) {
					throw new RuntimeException('Apply the saved mDNS Bridge settings to stop the running bridge first.');
				}
				$devices = InterfaceBinding::internalDevices($doc, array_keys($policy->bindings), $this->interfaces->collect(), requireMulticast: true);
				$text = $policy->configuration();
				$record = ['sha256' => hash('sha256', $text), 'family' => $policy->family(), 'devices' => $devices, 'reflection' => $policy->fields['reflection']];
				$pid = $this->process->pid();
				if ($pid !== null && $this->record() === $record && $this->ready($pid, $record)) {
					return;
				}
				$this->stopOwned();
				PrivateFile::replace($this->config, $text);
				$this->process->start(fn(int $pid): bool => $this->ready($pid, $record));
				PrivateFile::replace($this->receipt, json_encode($record, JSON_THROW_ON_ERROR));
			} catch (Throwable $failure) {
				$this->stopOwned();
				throw $failure;
			}
		});
	}

	private function ready(int $pid, array $record): bool {
		return MdnsSockets::ready($pid, $record['family'], $record['devices'], 'avahi');
	}

	private function record(): ?array {
		if (!is_file($this->receipt) || !is_file($this->config)) {
			return null;
		}
		$row = json_decode(file_get_contents($this->receipt, length: 8193), true);
		if (!is_array($row) || !is_bool($row['reflection'] ?? null) || !in_array($row['family'] ?? '', ['ipv4', 'ipv6', 'both'], true)
			|| !is_array($row['devices'] ?? null) || !array_is_list($row['devices']) || !$row['devices'] || count($row['devices']) > 128
			|| ($row['sha256'] ?? null) !== hash_file('sha256', $this->config)) {
			throw new RuntimeException('The Avahi runtime receipt differs from its configuration.');
		}
		foreach ($row['devices'] as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
				throw new RuntimeException('Invalid Avahi runtime interface.');
			}
		}
		return $row;
	}

	public function status(): array {
		return $this->state->exclusive(function (): array {
			$pid = $this->process->pid();
			if ($pid === null) {
				return ['running' => false, 'reflection' => false];
			}
			$row = $this->record();
			if ($row === null || !$this->ready($pid, $row)) {
				throw new RuntimeException('The Avahi listener differs from its approved configuration.');
			}
			return ['running' => true, 'reflection' => $row['reflection']];
		});
	}

	public function reflecting(): bool {
		return $this->status()['reflection'];
	}

	private function stopOwned(): void {
		$this->process->stop();
		foreach ([$this->receipt, $this->config] as $file) {
			if (is_file($file) && !unlink($file)) {
				throw new RuntimeException('Could not remove stopped Avahi runtime state.');
			}
		}
	}

	public function stop(): void {
		$this->state->exclusive($this->stopOwned(...));
	}
}
