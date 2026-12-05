<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/** Runs tailscaled under supervision and brings it up with the saved settings. */
final readonly class TailscaleRuntime {
	private string $receipt;

	/** @param Closure(list<string>): CommandOutput|null $run */
	public function __construct(private PrivateServiceState $state = new PrivateServiceState(TailscaleCommands::DIRECTORY), private ?Closure $run = null) {
		$this->receipt = $state->directory . '/applied.json';
	}

	private function run(array $argv): CommandOutput {
		return ($this->run ?? new GuardedCommand())($argv);
	}

	/** @return array{credentials:string,arguments:list<string>,stateDir:string}|null */
	private function record(): ?array {
		$text = PrivateFile::read($this->receipt, 8192);
		if ($text === null) {
			return null;
		}
		$row = json_decode($text, true);
		if (!is_array($row) || !is_string($row['credentials'] ?? null) || !is_string($row['stateDir'] ?? null) || !TailscalePolicy::validDirectory($row['stateDir'])
			|| !is_array($row['arguments'] ?? null) || !array_is_list($row['arguments']) || array_any($row['arguments'], static fn(mixed $item): bool => !is_string($item))) {
			throw new RuntimeException('The Tailscale runtime receipt is damaged.');
		}
		return $row;
	}

	private function daemon(array $arguments): SupervisedDaemon {
		return new SupervisedDaemon($this->state, TailscaleCommands::DAEMON, $arguments);
	}

	public function running(): bool {
		return $this->state->exclusive(function (): bool {
			$record = $this->record();
			return $record !== null && $this->daemon($record['arguments'])->pid() !== null;
		});
	}

	/** Bring the daemon in line with the saved policy. Credentials that changed since the last start flush the local state first. */
	public function apply(TailscalePolicy $policy): void {
		$this->state->exclusive(function () use ($policy): void {
			$record = $this->record();
			if (!$policy->enabled) {
				$this->stopRecorded($record);
				return;
			}
			$arguments = TailscaleCommands::daemon($policy);
			$digest = $policy->credentialDigest();
			$unchanged = $record !== null && $record['arguments'] === $arguments && $record['credentials'] === $digest;
			if (!$unchanged) {
				$this->stopRecorded($record);
				if ($record !== null && $record['credentials'] !== $digest) {
					$this->removeState($record['stateDir']);
				}
				if ($this->run(['/sbin/kldstat', '-q', '-m', 'if_tuntap'])->exitCode !== 0) {
					$this->run(['/sbin/kldload', 'if_tuntap']);
				}
				if (!is_dir($policy->stateDir) && !@mkdir($policy->stateDir, 0700, true) && !is_dir($policy->stateDir)) {
					throw new RuntimeException('Could not create the Tailscale state directory.');
				}
				PrivateFile::replace($this->receipt, json_encode(['credentials' => $digest, 'arguments' => $arguments, 'stateDir' => $policy->stateDir], JSON_THROW_ON_ERROR));
				try {
					$this->daemon($arguments)->start(fn(int $pid): bool => file_exists(TailscaleCommands::SOCKET)
						&& $this->run(['/sbin/ifconfig', TailscaleCommands::DEVICE])->exitCode === 0);
				} catch (Throwable $failure) {
					$this->stopRecorded($this->record());
					throw $failure;
				}
				$this->run(['/sbin/ifconfig', TailscaleCommands::DEVICE, 'group', TailscaleCommands::GROUP]);
			}
			$this->up($policy);
		});
	}

	private function up(TailscalePolicy $policy): void {
		$keyFile = null;
		if ($policy->hasKey()) {
			$keyFile = $this->state->directory . '/authkey';
			PrivateFile::replace($keyFile, $policy->authKey());
		}
		try {
			if ($this->run(TailscaleCommands::up($policy, $keyFile))->exitCode !== 0) {
				throw new RuntimeException('Unable to bring up Tailscale. Check authentication.');
			}
		} finally {
			if ($keyFile !== null && is_file($keyFile)) {
				unlink($keyFile);
			}
		}
	}

	private function stopRecorded(?array $record): void {
		if ($record !== null) {
			$this->daemon($record['arguments'])->stop(10);
		}
	}

	private function removeState(string $directory): void {
		$file = $directory . '/tailscaled.state';
		if (is_file($file) && !unlink($file)) {
			throw new RuntimeException('Could not remove the Tailscale state.');
		}
	}

	public function stop(): void {
		$this->state->exclusive(fn() => $this->stopRecorded($this->record()));
	}

	/** Logout and clean: stop the daemon and flush the local state cache (the next start authenticates again). */
	public function clean(string $stateDir): void {
		$this->state->exclusive(function () use ($stateDir): void {
			$record = $this->record();
			if ($record !== null && $this->daemon($record['arguments'])->pid() !== null) {
				$this->run([TailscaleCommands::CLI, '--socket=' . TailscaleCommands::SOCKET, 'logout']);
			}
			$this->stopRecorded($record);
			$this->removeState($stateDir);
			if (is_file($this->receipt) && !unlink($this->receipt)) {
				throw new RuntimeException('Could not remove the Tailscale runtime receipt.');
			}
		});
	}

	/** @return array{running:bool,online:bool,backend:string,health:list<string>} */
	public function backend(): array {
		$state = ['running' => false, 'online' => false, 'backend' => '', 'health' => []];
		if (!$this->running()) {
			return $state;
		}
		$state['running'] = true;
		$reply = $this->run([TailscaleCommands::CLI, '--socket=' . TailscaleCommands::SOCKET, 'status', '--json']);
		$json = $reply->exitCode === 0 ? json_decode($reply->stdout, true) : null;
		if (is_array($json)) {
			$state['backend'] = is_string($json['BackendState'] ?? null) ? substr($json['BackendState'], 0, 32) : '';
			$state['online'] = ($json['Self']['Online'] ?? false) === true;
			$state['health'] = array_values(array_map(static fn(mixed $line): string => substr((string)$line, 0, 240),
				array_filter((array)($json['Health'] ?? []), 'is_string')));
		}
		return $state;
	}

	/** @return list<array{key:string,title:string,output:string,ok:bool}> */
	public function sections(): array {
		$rows = [];
		foreach (TailscaleCommands::statusSections() as $key => [$title, $argv]) {
			try {
				$reply = $this->run($argv);
				$rows[] = ['key' => $key, 'title' => $title, 'output' => substr($reply->stdout, 0, 65536), 'ok' => $reply->exitCode === 0];
			} catch (RuntimeException) {
				$rows[] = ['key' => $key, 'title' => $title, 'output' => '', 'ok' => false];
			}
		}
		return $rows;
	}

	/** @return list<array{name:string,version:string,comment:string}> */
	public function packages(): array {
		try {
			$reply = $this->run(['/usr/sbin/pkg', 'query', "%n\t%v\t%c", 'FreeSense-pkg-Tailscale', 'tailscale']);
		} catch (RuntimeException) {
			return [];
		}
		$rows = [];
		foreach (explode("\n", trim($reply->stdout)) as $line) {
			$parts = explode("\t", $line, 3);
			if (count($parts) === 3 && $reply->exitCode === 0) {
				$rows[] = ['name' => $parts[0], 'version' => $parts[1], 'comment' => $parts[2]];
			}
		}
		return $rows;
	}
}
