<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use FreeSense\System\{CommandOutput,PrivateServiceState,SupervisedDaemon};
use RuntimeException;

/** The CrowdSec engine process: registered with its own local API on first start, then a supervised daemon. FreeBSD only. */
final class CrowdSecRuntime {
	public const string STATE = '/var/run/freesense-crowdsec';
	public const string BINARY = '/usr/local/bin/crowdsec';
	public const string CONFIG_DIR = '/usr/local/etc/crowdsec';
	public const string CONFIG = self::CONFIG_DIR . '/config.yaml';
	public const string CREDENTIALS = self::CONFIG_DIR . '/local_api_credentials.yaml';

	private function daemon(PrivateServiceState $state): SupervisedDaemon {
		return new SupervisedDaemon($state, self::BINARY, ['-c', self::CONFIG]);
	}

	public function pid(): ?int {
		if (PrivateServiceState::absent(self::STATE)) return null;
		return (new PrivateServiceState(self::STATE))->exclusive(fn(): ?int => $this->daemon(new PrivateServiceState(self::STATE))->pid());
	}

	/** The engine needs a machine account for its local API; cscli creates one when the credentials file has none. */
	private function register(): void {
		$text = is_file(self::CREDENTIALS) ? (string)file_get_contents(self::CREDENTIALS, length: 65536) : '';
		if (preg_match('/^\s*login:\s*\S/m', $text) === 1) return;
		$result = CommandOutput::read(['/usr/bin/timeout', '30', CrowdSecCli::BINARY, 'machines', 'add', '--auto'], 65536,
			['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin', 'HOME' => '/root']);
		if ($result->exitCode !== 0) throw new RuntimeException('CrowdSec could not register with its local API.');
	}

	/** Start the engine, or restart it. Returns when the process exists; its first minutes (hub, parsers) are not waited for. */
	public function restart(): void {
		if (!is_executable(self::BINARY)) throw new RuntimeException('CrowdSec is not installed.');
		$this->register();
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(function () use ($state): void {
			$daemon = $this->daemon($state);
			$daemon->stop(10);
			$daemon->start(static fn(int $pid): bool => true);
		});
	}

	public function stop(): void {
		if (PrivateServiceState::absent(self::STATE)) return;
		$state = new PrivateServiceState(self::STATE);
		$state->exclusive(fn() => $this->daemon($state)->stop(10));
	}
}
