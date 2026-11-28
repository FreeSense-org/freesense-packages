<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\UdpRelay;

use Closure;
use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/** Reconcile each saved instance independently, withdrawing old port/interface ownership before starting replacements. */
final readonly class RelayService {
	private Closure $process;
	private Closure $ready;
	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-udp-relay'),
		private SnapshotCollector $interfaces = new SnapshotCollector(), ?Closure $process = null, ?Closure $ready = null, NetworkFacts $network = new SystemInfo()) {
		$this->process = $process ?? static fn(PrivateServiceState $state, array $arguments): SupervisedDaemon =>
			new SupervisedDaemon($state, '/usr/local/sbin/udpbroadcastrelay', $arguments);
		$this->ready = $ready ?? static fn(int $pid, int $port): bool => self::listening($pid, $port, $network);
	}

	private static function listening(int $pid, int $port, NetworkFacts $network): bool {
		foreach ($network->sockets('inet') as $socket) {
			if ($socket['listening'] === true && $socket['pid'] === $pid && $socket['proto'] === 'udp4' && $socket['local']['port'] === $port) {
				return true;
			}
		}
		return false;
	}

	private function slot(int $id): RelaySlot {
		return new RelaySlot($id, new PrivateServiceState($this->state->directory . '/instance-' . $id), $this->process, $this->ready);
	}

	private function managed(): array {
		$ids = [];
		for ($id = 1; $id <= 63; ++$id) {
			if (is_dir($this->state->directory . '/instance-' . $id)) {
				$ids[] = $id;
			}
		}
		return $ids;
	}

	private static function target(array $row, DOMDocument $doc, InterfaceSnapshot $snapshot): array {
		$devices = InterfaceBinding::internalDevices($doc, $row['roles'], $snapshot);
		if ($devices !== $row['devices']) {
			throw new RuntimeException('The saved physical interface binding changed.');
		}
		foreach ($devices as $name) {
			$link = $snapshot->devices[$name];
			$usable = false;
			foreach ($link['inet'] as $inet) {
				if (IpLiteral::parse($inet['address'])?->isIpv4Unicast() && is_int($inet['prefix']) && $inet['prefix'] >= 1 && $inet['prefix'] <= 30) {
					$usable = true;
					break;
				}
			}
			if (!$usable || !in_array('BROADCAST', $link['flags'], true)) {
				throw new RuntimeException('A selected relay interface lacks an IPv4 broadcast network.');
			}
		}
		return ['port' => $row['port'], 'devices' => $devices];
	}

	public function apply(DOMDocument $doc, RelayCatalog $catalog): void {
		$this->state->exclusive(function () use ($doc, $catalog): void {
			$desired = $errors = [];
			if ($catalog->enabled) {
				$rows = array_filter($catalog->data()['instances'], static fn(array $row): bool => $row['enabled']);
				try {
					$snapshot = $rows ? $this->interfaces->collect() : null;
				} catch (Throwable $error) {
					$this->reconcile([], []);
					throw $error;
				}
				foreach ($rows as $row) {
					try {
						$desired[$row['id']] = self::target($row, $doc, $snapshot);
					} catch (Throwable) {
						$errors[$row['id']] = 'review interface assignment and IPv4 broadcast address';
					}
				}
			}
			$this->reconcile($desired, $errors);
		});
	}

	private function reconcile(array $desired, array $errors): void {
		foreach ($this->managed() as $id) {
			try {
				$slot = $this->slot($id);
				$previous = $slot->recorded();
				if ($previous === null) {
					continue;
				}
				if ($previous === ($desired[$id] ?? null) && $slot->pid($previous) !== null) {
					unset($desired[$id]);
					continue;
				}
				$slot->withdraw($previous);
			} catch (Throwable) {
				$errors[$id] = 'could not verify or withdraw the previous owned process';
				unset($desired[$id]);
			}
		}
		foreach ($desired as $id => $record) {
			try {
				$this->slot($id)->launch($record);
			} catch (Throwable) {
				$errors[$id] = 'could not start and verify its UDP listener';
			}
		}
		if ($errors) {
			ksort($errors);
			$messages = [];
			foreach ($errors as $id => $reason) {
				$messages[] = "Instance $id: $reason.";
			}
			throw new RuntimeException(implode(' ', $messages));
		}
	}

	public function active(): array {
		return $this->state->exclusive(function (): array {
			$active = [];
			foreach ($this->managed() as $id) {
				$slot = $this->slot($id);
				$record = $slot->recorded();
				if ($record !== null) {
					$pid = $slot->pid($record) ?? throw new RuntimeException("Instance $id has no confirmed listener.");
					$active[] = ['id' => $id, 'pid' => $pid] + $record;
				}
			}
			return $active;
		});
	}

	public function stop(): void {
		$this->state->exclusive(fn() => $this->reconcile([], []));
	}
}
