<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\System\{CommandOutput, PrivateServiceState, SupervisedDaemon};
use RuntimeException;

/** Squid under daemon(8) in the foreground (`-N`): one supervised process, found through its locked PID record. FreeBSD only. */
final readonly class SquidProcess implements ProxyProcess {
	public const string STATE = '/var/run/freesense-webgateway';
	public const string BINARY = '/usr/local/sbin/squid';
	public const string CONFIG = '/usr/local/etc/squid/freesense.conf';
	public const int WAIT_SECONDS = 20;

	private function daemon(PrivateServiceState $state): SupervisedDaemon {
		return new SupervisedDaemon($state, self::BINARY, ['-N', '-f', self::CONFIG], selfDropUser: 'squid');
	}

	public function running(): bool {
		if (PrivateServiceState::absent(self::STATE)) {
			return false;
		}
		$state = new PrivateServiceState(self::STATE);
		return $state->exclusive(fn(): bool => $this->daemon($state)->pid() !== null);
	}

	public function start(string $socket): void {
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(function () use ($state, $socket): void {
			$daemon = $this->daemon($state);
			$daemon->stop(10);
			$daemon->start(static fn(int $pid): bool => $pid > 0);
			for ($i = 0; $i < self::WAIT_SECONDS * 4; ++$i) {
				$connection = @fsockopen(...self::target($socket), timeout: 0.5);
				if ($connection !== false) {
					fclose($connection);
					return;
				}
				usleep(250000);
			}
			$daemon->stop(10);
			throw new RuntimeException('Squid did not open its listener.');
		});
	}

	/** @return array{0:string,1:int} */
	private static function target(string $socket): array {
		$position = strrpos($socket, ':');
		return [trim(substr($socket, 0, (int)$position), '[]'), (int)substr($socket, (int)$position + 1)];
	}

	public function stop(): void {
		if (PrivateServiceState::absent(self::STATE)) {
			return;
		}
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(fn() => $this->daemon($state)->stop(15));
	}

	public function reload(): void {
		$result = CommandOutput::read([self::BINARY, '-k', 'reconfigure', '-f', self::CONFIG], 4096, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('Squid did not accept the reload.');
		}
	}
}
