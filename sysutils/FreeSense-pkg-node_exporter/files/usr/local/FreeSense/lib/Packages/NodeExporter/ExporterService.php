<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NodeExporter;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\{NetworkFacts,ProcessFacts,SystemInfo};
use FreeSense\System\ProcessLookup;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/* FreeBSD daemon owns a locked child PID file for the unprivileged package process. */
final readonly class ExporterService {
	public function __construct(private string $directory = '/var/run/freesense-node-exporter',
		private string $binary = '/usr/local/bin/node_exporter', private ProcessFacts $processes = new SystemInfo(),
		private NetworkFacts $network = new SystemInfo()) {
		if (!is_dir($directory) && !mkdir($directory, 0700)) {
			throw new RuntimeException('Could not create the exporter state directory.');
		}
		if (realpath($directory) !== $directory || fileowner($directory) !== 0 || (fileperms($directory) & 0777) !== 0700) {
			throw new RuntimeException('Exporter state requires its own private root-owned directory.');
		}
	}

	public function running(): bool {
		return $this->locked(fn(): bool => $this->pid() !== null);
	}

	public function stop(): void {
		$this->locked($this->stopOwned(...));
	}

	public function apply(ExporterPolicy $desired): void {
		$this->locked(function () use ($desired): void {
			$file = $this->directory . '/confirmed.json';
			$prior = is_file($file) ? ExporterPolicy::fromReceipt(json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR)) : null;
			$pid = $this->pid();
			if ($pid !== null && $prior?->fields === $desired->fields && $this->matches($pid, $desired)) {
				return;
			}
			if ($pid !== null) {
				$this->stopOwned();
			}
			try {
				if ($desired->fields['enabled']) {
					$this->start($desired);
				}
				PrivateFile::replace($file, json_encode($desired->fields, JSON_THROW_ON_ERROR));
			} catch (Throwable $failure) {
				$this->stopOwned();
				if ($prior !== null && $prior->fields['enabled']) {
					$this->start($prior);
					throw new RuntimeException('Exporter apply failed. The previous listener was restored.', previous: $failure);
				}
				throw new RuntimeException('Exporter apply failed. The exporter is stopped.', previous: $failure);
			}
		});
	}

	private function locked(Closure $operation): mixed {
		$lock = fopen($this->directory . '/service.lock', 'ce');
		if ($lock === false) {
			throw new RuntimeException('Could not open the exporter lock.');
		}
		try {
			if (!flock($lock, LOCK_EX)) {
				throw new RuntimeException('Could not lock exporter state.');
			}
			return $operation();
		} finally {
			fclose($lock);
		}
	}

	private function pid(): ?int {
		$pidfile = $this->directory . '/child.pid';
		clearstatcache(true, $pidfile);
		if (!file_exists($pidfile)) {
			return null;
		}
		$process = (new ProcessLookup($this->processes))->locked($pidfile, ['user' => 'nobody', 'comm' => 'node_exporter']);
		if ($process === null) {
			return null;
		}
		if ($process['path'] !== $this->binary) {
			throw new RuntimeException('The running process does not match the package exporter.');
		}
		return $process['pid'];
	}

	private function matches(int $pid, ExporterPolicy $desired): bool {
		$process = (new ProcessLookup($this->processes))->process($pid);
		if ($process === null || $process['args'] !== [$this->binary, ...$desired->arguments()]) {
			return false;
		}
		return self::ownsListener($this->network->sockets('inet'), $pid, $desired->fields['port']);
	}

	/** Verify exclusive ownership of the IPv4 loopback listener on the port. */
	public static function ownsListener(array $sockets, int $pid, int $port): bool {
		$owned = false;
		foreach ($sockets as $socket) {
			if ($socket['proto'] !== 'tcp4' || $socket['listening'] !== true || $socket['local']['address'] !== '127.0.0.1' || $socket['local']['port'] !== $port) {
				continue;
			}
			// A freshly exec'd process can temporarily inherit the caller's listener.
			if ($socket['user'] !== 'nobody' || $socket['pid'] !== $pid) {
				return false;
			}
			$owned = true;
		}
		return $owned;
	}

	private function start(ExporterPolicy $settings): void {
		if (realpath($this->binary) !== $this->binary || !is_executable($this->binary)) {
			throw new RuntimeException('The FreeBSD node_exporter executable is unavailable.');
		}
		$launch = ['/usr/sbin/daemon', '-f', '-p', $this->directory . '/child.pid', '-u', 'nobody', $this->binary, ...$settings->arguments()];
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments($launch), 512);
		if ($result->exitCode === 0) {
			for ($i = 0; $i < 40; ++$i) {
				usleep(50000);
				$pid = $this->pid();
				if ($pid !== null && $this->matches($pid, $settings)) {
					return;
				}
			}
		}
		throw new RuntimeException('The exporter did not open the requested loopback listener.');
	}

	private function stopOwned(): void {
		if ($this->pid() === null) {
			return;
		}
		$result = CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->directory . '/child.pid',
			'-u', 'nobody', '-x', 'node_exporter'], 256);
		if ($result->exitCode === 0) {
			for ($i = 0; $i < 40; ++$i) {
				usleep(50000);
				if ($this->pid() === null) {
					return;
				}
			}
		}
		throw new RuntimeException('The managed exporter did not stop.');
	}
}
