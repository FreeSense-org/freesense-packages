<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

/** The Suricata processes, one supervised daemon per interface instance. FreeBSD only: the callers check the platform. */
final readonly class Runtime {
	public function __construct(private Paths $paths = new Paths()) {}

	private function state(string $uuid): PrivateServiceState {
		$run = $this->paths->run();
		if (!is_dir($run) && !@mkdir($run, 0700, true) && !is_dir($run)) throw new RuntimeException('Cannot create the Suricata state directory.');
		return new PrivateServiceState($this->paths->state($uuid));
	}

	/** The daemon of an instance; arguments name the instance's own configuration and device. */
	public function daemon(string $uuid, string $device): SupervisedDaemon {
		return new SupervisedDaemon($this->state($uuid), Paths::BINARY, self::arguments($this->paths->instance($uuid), $device));
	}

	/** @return list<string> */
	public static function arguments(string $dir, string $device): array {
		return ['-c', $dir . '/suricata.yaml', '-i', $device];
	}

	public function pid(string $uuid, string $device): ?int {
		if (PrivateServiceState::absent($this->paths->state($uuid))) return null;
		return $this->state($uuid)->exclusive(fn(): ?int => $this->daemon($uuid, $device)->pid());
	}

	/** Start or restart an instance. It is accepted once its process exists; loading a large rule set takes a while longer. */
	public function restart(string $uuid, string $device): void {
		$state = $this->state($uuid);
		$state->exclusive(function () use ($uuid, $device): void {
			$daemon = $this->daemon($uuid, $device);
			$daemon->stop(15);
			$daemon->start(static fn(int $pid): bool => true);
		});
	}

	public function stop(string $uuid, string $device): void {
		if (PrivateServiceState::absent($this->paths->state($uuid))) return;
		$this->state($uuid)->exclusive(fn() => $this->daemon($uuid, $device)->stop(15));
	}

	/** Reload the rules of a running instance without restarting it (SIGUSR2). */
	public function reload(string $uuid, string $device): bool {
		$pid = $this->pid($uuid, $device);
		if ($pid === null) return false;
		return CommandOutput::read(['/bin/kill', '-USR2', (string)$pid], 128)->exitCode === 0;
	}

	/** Check an instance's configuration with the engine before it replaces the working one. */
	public function validate(string $yaml, string $logDir): void {
		if (!is_executable(Paths::BINARY)) throw new RuntimeException('Suricata is not installed.');
		$check = CommandOutput::read([Paths::BINARY, '-T', '-c', $yaml, '-l', $logDir], 65536, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		if ($check->exitCode !== 0) {
			$lines = array_values(array_filter(explode("\n", trim($check->stdout)), static fn(string $l): bool => stripos($l, 'error') !== false));
			throw new RuntimeException('Suricata rejected the configuration: ' . substr(trim((string)end($lines)), 0, 300));
		}
	}

	/** The version of the installed engine, or '' when it is not installed. */
	public function version(): string {
		if (!is_executable(Paths::BINARY)) return '';
		$out = CommandOutput::read([Paths::BINARY, '-V'], 1024, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		return preg_match('/(\d+\.\d+\.\d+)/', $out->stdout, $m) === 1 ? $m[1] : '';
	}
}
