<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZeroTier;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use RuntimeException;

/** Starts and stops the zerotier-one daemon through its own rc script so that the saved enable setting decides. */
final readonly class ZeroTierService {
	private const string RC = '/usr/sbin/service';

	/** @param Closure(list<string>): CommandOutput|null $run */
	public function __construct(private ?Closure $run = null) {}

	private function rc(string $verb): CommandOutput {
		return ($this->run ?? new GuardedCommand())([self::RC, 'zerotier', $verb]);
	}

	public function running(): bool {
		return $this->rc('onestatus')->exitCode === 0;
	}

	public function apply(ZeroTierPolicy $policy): void {
		$running = $this->running();
		if ($policy->enabled && !$running && $this->rc('onestart')->exitCode !== 0) {
			throw new RuntimeException('The ZeroTier service did not start.');
		}
		if (!$policy->enabled && $running) {
			$this->stop();
		}
	}

	public function stop(): void {
		if ($this->running() && $this->rc('onestop')->exitCode !== 0) {
			throw new RuntimeException('The ZeroTier service did not stop.');
		}
	}
}
