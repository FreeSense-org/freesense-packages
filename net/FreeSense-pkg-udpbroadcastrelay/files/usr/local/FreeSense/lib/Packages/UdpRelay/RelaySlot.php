<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\UdpRelay;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** Persist the argv needed to identify this exact child before daemon(8) can launch it. */
final readonly class RelaySlot {
	private string $receipt;

	public function __construct(private int $id, private PrivateServiceState $state, private Closure $process, private Closure $ready) {
		$this->receipt = $state->directory . '/instance.json';
	}

	public function recorded(): ?array {
		clearstatcache(true, $this->receipt);
		$stat = @lstat($this->receipt);
		if ($stat === false) {
			// A process with an unrecognized argv cannot be claimed through a stray locked PID file.
			($this->process)($this->state, ['--id', (string)$this->id])->pid();
			return null;
		}
		if (($stat['mode'] & 0170777) !== 0100600 || $stat['nlink'] !== 1 || $stat['uid'] !== 0 || $stat['size'] > 1024) {
			throw new RuntimeException('Invalid relay process receipt.');
		}
		$record = json_decode(file_get_contents($this->receipt), true, 4, JSON_THROW_ON_ERROR);
		if (!is_array($record) || array_keys($record) !== ['port','devices'] || !is_int($record['port']) || !PortRange::validPort($record['port'])
			|| !is_array($record['devices']) || !array_is_list($record['devices']) || count($record['devices']) < 2 || count($record['devices']) > 8) {
			throw new RuntimeException('Invalid relay process receipt.');
		}
		foreach ($record['devices'] as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
				throw new RuntimeException('Invalid relay process interface.');
			}
		}
		if (count(array_unique($record['devices'])) !== count($record['devices'])) {
			throw new RuntimeException('Repeated relay process interface.');
		}
		return $record;
	}

	private function daemon(array $record): object {
		$args = ['--id', (string)$this->id, '--port', (string)$record['port']];
		foreach ($record['devices'] as $device) {
			array_push($args, '--dev', $device);
		}
		return ($this->process)($this->state, $args);
	}

	public function pid(array $record): ?int {
		$pid = $this->daemon($record)->pid();
		return $pid !== null && ($this->ready)($pid, $record['port']) ? $pid : null;
	}

	public function withdraw(array $record): void {
		$this->daemon($record)->stop();
		if (!unlink($this->receipt)) {
			throw new RuntimeException('Could not clear the relay receipt.');
		}
	}

	public function launch(array $record): void {
		PrivateFile::replace($this->receipt, json_encode($record, JSON_THROW_ON_ERROR));
		try {
			$this->daemon($record)->start(fn (int $pid): bool => ($this->ready)($pid, $record['port']));
		} catch (\Throwable $failure) {
			$this->withdraw($record);
			throw $failure;
		}
	}
}
