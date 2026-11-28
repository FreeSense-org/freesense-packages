<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MdnsBridge;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\MdnsSockets;
use FreeSense\Packages\Avahi\AvahiService;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/** Reconcile the saved interface and filter choices with a single package-owned bridge. */
final readonly class BridgeService {
	private SupervisedDaemon $process;
	private string $config;
	private string $receipt;

	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-mdns-bridge'),
		string $binary = '/usr/local/bin/mdns-bridge', private SnapshotCollector $interfaces = new SnapshotCollector()) {
		$this->config = $state->directory . '/active.conf';
		$this->receipt = $state->directory . '/confirmed.json';
		$this->process = new SupervisedDaemon($state, $binary,
			['-f', '-s', '-c', $this->config, '-p', $state->directory . '/native.pid']);
	}

	public function apply(BridgePolicy $policy, DOMDocument $doc): void {
		$this->state->exclusive(function () use ($policy, $doc): void {
			if (!$policy->enabled) {
				$this->stopOwned();
				return;
			}
			try {
				$policy->requireConfiguration($doc);
				if (is_dir('/var/run/freesense-avahi') && class_exists(AvahiService::class) && (new AvahiService())->reflecting()) {
					throw new RuntimeException('Apply the saved Avahi settings to stop its running reflector first.');
				}
				$devices = InterfaceBinding::internalDevices($doc, $policy->roles, $this->interfaces->collect(), requireMulticast: true);
				$text = $this->render($policy, $devices);
				$receipt = ['sha256' => hash('sha256', $text), 'family' => $policy->family, 'devices' => $devices];
				$pid = $this->process->pid();
				if ($pid !== null && $receipt === $this->confirmed() && MdnsSockets::ready($pid, $receipt['family'], $receipt['devices'])) {
					return;
				}
				$this->stopOwned();
				PrivateFile::replace($this->config, $text);
				$this->process->start(fn (int $pid): bool => MdnsSockets::ready($pid, $receipt['family'], $receipt['devices']));
				PrivateFile::replace($this->receipt, json_encode($receipt, JSON_THROW_ON_ERROR));
			} catch (Throwable $failure) {
				// The new selection may have withdrawn a link or service. Keep that selection closed on failure.
				$this->stopOwned();
				throw $failure;
			}
		});
	}

	private function render(BridgePolicy $policy, array $devices): string {
		$lines = ['[global]', 'interfaces = ' . implode(', ', $devices)];
		if ($policy->family !== 'both') {
			$lines[] = ($policy->family === 'ipv4' ? 'disable-ipv6' : 'disable-ipv4') . ' = yes';
		}
		if ($policy->filterMode !== 'none') {
			$lines[] = $policy->filterMode . '-inbound-filters = ' . implode(', ', $policy->filters);
		}
		return implode("\n", $lines) . "\n";
	}

	private function confirmed(): ?array {
		if (!is_file($this->receipt) || !is_file($this->config)) {
			return null;
		}
		$json = file_get_contents($this->receipt, length: 1025);
		$row = is_string($json) && strlen($json) <= 1024 ? json_decode($json, true) : null;
		if (!is_array($row) || !in_array($row['family'] ?? '', ['ipv4', 'ipv6', 'both'], true)
			|| !is_array($row['devices'] ?? null) || !array_is_list($row['devices'])
			|| count($row['devices']) < 2 || count($row['devices']) > 8
			|| ($row['sha256'] ?? '') !== hash_file('sha256', $this->config)) {
			return null;
		}
		foreach ($row['devices'] as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
				return null;
			}
		}
		return $row;
	}

	public function running(): bool {
		return $this->state->exclusive(function (): bool {
			$pid = $this->process->pid();
			if ($pid === null) {
				return false;
			}
			$receipt = $this->confirmed();
			if ($receipt === null || !MdnsSockets::ready($pid, $receipt['family'], $receipt['devices'])) {
				throw new RuntimeException('The mDNS bridge differs from its confirmed configuration or listeners.');
			}
			return true;
		});
	}

	public function stop(): void {
		$this->state->exclusive($this->stopOwned(...));
	}

	private function stopOwned(): void {
		$this->process->stop();
		foreach ([$this->receipt, $this->config] as $file) {
			if (is_file($file) && !unlink($file)) {
				throw new RuntimeException('Could not clear mDNS runtime state.');
			}
		}
	}
}
