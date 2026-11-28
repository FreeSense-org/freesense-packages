<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** Operate only the locked supervisor child serving the package-owned TFTP root. */
final readonly class ListenerProcess {
	private const string READ_ONLY = "aP .*\na~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$\n";

	public function __construct(private string $directory, private string $binary, private string $root,
		private ProcessFacts $processes = new SystemInfo(), private NetworkFacts $network = new SystemInfo()) {}

	public function start(ListenerPolicy $desired): void {
		clearstatcache(true);
		if (realpath($this->binary) !== $this->binary || !is_executable($this->binary)
			|| realpath($this->root) !== $this->root || !is_dir($this->root)
			|| fileowner($this->root) !== 0 || (fileperms($this->root) & 0022) !== 0) {
			throw new RuntimeException('The TFTP executable or protected file directory is unavailable.');
		}
		$this->checkListeners($desired, null);
		PrivateFile::replace($this->directory . '/readonly.map', self::READ_ONLY);
		PrivateFile::replace($this->directory . '/active.json', json_encode($desired->fields, JSON_THROW_ON_ERROR));
		$launch = ['/usr/sbin/daemon', '-f', '-p', $this->directory . '/child.pid', ...$this->arguments($desired)];
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments($launch), 512);
		if ($result->exitCode === 0) {
			for ($i = 0; $i < 40; ++$i) {
				usleep(50000);
				try {
					$pid = $this->pid();
					if ($pid !== null) {
						$this->checkListeners($desired, $pid);
						return;
					}
				} catch (RuntimeException) {
					// The executable, PID record and listener become visible at different times.
				}
			}
		}
		throw new RuntimeException('TFTP did not open the requested listener.');
	}

	public function active(): ?ListenerPolicy {
		$pid = $this->pid();
		if ($pid === null) {
			return null;
		}
		$policy = $this->receipt('active');
		$this->checkListeners($policy, $pid);
		return $policy;
	}

	public function stop(): void {
		if ($this->pid() === null) {
			return;
		}
		CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->directory . '/child.pid', '-u', 'root', '-x', 'in.tftpd'], 128);
		for ($i = 0; $i < 40; ++$i) {
			usleep(50000);
			if ($this->pid() === null) {
				return;
			}
		}
		throw new RuntimeException('The managed TFTP listener did not stop.');
	}

	private function pid(): ?int {
		$file = $this->directory . '/child.pid';
		clearstatcache(true, $file);
		if (!file_exists($file)) {
			return null;
		}
		$process = (new ProcessLookup($this->processes))->locked($file, ['user' => 'root', 'comm' => 'in.tftpd']);
		if ($process === null) {
			$handle = @fopen($file, 'rb');
			if ($handle === false) {
				return null;
			}
			try {
				if (flock($handle, LOCK_SH | LOCK_NB)) {
					return null;
				}
			} finally {
				fclose($handle);
			}
			throw new RuntimeException('Cannot identify the holder of the private TFTP PID record.');
		}
		if ($process['path'] !== $this->binary || $process['args'] !== $this->arguments($this->receipt('active'))) {
			throw new RuntimeException('The private TFTP record does not match the managed process.');
		}
		return $process['pid'];
	}

	private function arguments(ListenerPolicy $policy): array {
		return [$this->binary, ...$policy->arguments($this->root, $this->directory . '/readonly.map')];
	}

	public function receipt(string $name): ListenerPolicy {
		if (!in_array($name, ['confirmed', 'active'], true)) {
			throw new RuntimeException('Unknown TFTP state record.');
		}
		$data = @file_get_contents($this->directory . '/' . $name . '.json', length: 2049);
		if ($data === false || strlen($data) > 2048 || !is_array($record = json_decode($data, true))) {
			throw new RuntimeException('Cannot read the saved TFTP service state.');
		}
		return ListenerPolicy::fromReceipt($record);
	}

	private function checkListeners(ListenerPolicy $desired, ?int $pid): void {
		$endpoint = $desired->endpoint();
		$family = str_contains($desired->fields['address'], ':') ? '6' : '4';
		$owned = false;
		foreach (['inet', 'inet6'] as $kind) {
			foreach ($this->network->sockets($kind) as $socket) {
				if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'udp') || $socket['local']['port'] !== 69) {
					continue;
				}
				$address = $socket['local']['address'];
				$local = ($address === '' ? '*' : ($kind === 'inet6' ? "[$address]" : $address)) . ':69';
				// An unspecified IPv6 address may also serve IPv4 (sockstat's udp46), so it counts for both families.
				$proto = $kind === 'inet6' && $address === '' ? 'udp46' : $socket['proto'];
				if ($pid !== null && $socket['pid'] === $pid) {
					if ($socket['user'] !== 'root' || $local !== $endpoint) {
						throw new RuntimeException('The TFTP process has an unexpected listening address.');
					}
					$owned = true;
				} elseif (str_contains($proto, $family) && in_array($local, [$endpoint, '*:69', '[::]:69', '0.0.0.0:69'], true)) {
					throw new RuntimeException('Another process owns the requested TFTP address.');
				}
			}
		}
		if ($pid !== null && !$owned) {
			throw new RuntimeException('TFTP has no verified listener on the requested address.');
		}
	}
}
