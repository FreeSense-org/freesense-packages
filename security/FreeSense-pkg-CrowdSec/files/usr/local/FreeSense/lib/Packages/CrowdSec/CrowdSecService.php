<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\System\{CommandOutput,SupervisedDaemon};
use RuntimeException;

/** Turn the saved settings into a running engine, refresh the blocklist table from its decisions and report the state. */
final readonly class CrowdSecService {
	public const string LOCK = '/var/run/freesense-crowdsec.firewall.lock';
	public const string SBIN = '/usr/local/sbin/freesense-crowdsec';

	/** @param ?Closure():void $spawn a test supplies the background starter; @param ?Closure():bool $alive a test says whether the engine runs */
	public function __construct(private ?CrowdSecRuntime $runtime = null, private ?CrowdSecFirewall $firewall = null, private ?CrowdSecState $state = null,
		private ?Closure $spawn = null, private ?CrowdSecCli $cli = null, private bool $native = PHP_OS === 'FreeBSD', private ?Closure $alive = null) {}

	public function native(): bool {
		return $this->native;
	}

	private function runtime(): CrowdSecRuntime {
		return $this->runtime ?? new CrowdSecRuntime();
	}

	public function state(): CrowdSecState {
		return $this->state ?? new CrowdSecState();
	}

	public function cli(): CrowdSecCli {
		return $this->cli ?? new CrowdSecCli(null, $this->running(...));
	}

	public function running(): bool {
		if ($this->alive !== null) return ($this->alive)();
		if (!$this->native) return false;
		try {
			return $this->runtime()->pid() !== null;
		} catch (RuntimeException) {
			return false;
		}
	}

	/** @return array{state:string,running:bool} unavailable, disabled, stopped or running */
	public function status(CrowdSecSettings $settings): array {
		if (!$this->native) return ['state' => 'unavailable', 'running' => false];
		$running = $this->running();
		return ['state' => $running ? 'running' : ($settings->enable ? 'stopped' : 'disabled'), 'running' => $running];
	}

	/** Start the engine when enabled and stopped, stop it when disabled. Call with the configuration lock held. */
	public function apply(CrowdSecSettings $settings): void {
		if (!$this->native) return;
		try {
			if ($settings->enable) {
				if (!$this->running()) $this->runtime()->restart();
			} elseif ($this->running()) {
				$this->runtime()->stop();
			}
		} catch (RuntimeException $failure) {
			throw new PackageRefused($failure->getMessage());
		}
	}

	/** Restart the running engine so that it reads changed parsers and scenarios. */
	public function restart(): void {
		if (!$this->native) return;
		try {
			$this->runtime()->restart();
		} catch (RuntimeException $failure) {
			throw new PackageRefused($failure->getMessage());
		}
	}

	public function stop(): void {
		if ($this->native) $this->runtime()->stop();
	}

	/** Load the firewall hook and fill the table in the background: the load needs the configuration lock the page's save still holds. */
	public function scheduleFirewall(): void {
		if ($this->spawn !== null) {
			($this->spawn)();
			return;
		}
		if (!$this->native) return;
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/usr/bin/lockf', '-t', '60', self::LOCK, self::SBIN, 'firewall']),
			512, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
		if ($result->exitCode !== 0) throw new PackageRefused('The firewall rule could not be loaded in the background.');
	}

	/**
	 * Replace the members of the blocklist table with the active decisions. The table is kept as it is while CrowdSec is stopped or cannot
	 * answer, so a restart of the engine never opens the firewall.
	 * @return array{ok:bool,count:int,skipped:int,message:string}
	 */
	public function sync(CrowdSecSettings $settings): array {
		$firewall = $this->firewall ?? new CrowdSecFirewall();
		if (!$settings->enable || !$this->running()) return ['ok' => true, 'count' => -1, 'skipped' => 0, 'message' => 'idle'];
		$decisions = $this->cli()->decisions($settings->community);
		if ($decisions === null) {
			$result = ['ok' => false, 'count' => -1, 'skipped' => 0, 'message' => 'The decisions could not be read.'];
		} else {
			$use = CrowdSecFirewall::addresses($decisions);
			try {
				$firewall->replace($use['addresses']);
				$result = ['ok' => true, 'count' => count($use['addresses']), 'skipped' => $use['skipped'], 'message' => ''];
			} catch (RuntimeException $failure) {
				$result = ['ok' => false, 'count' => -1, 'skipped' => $use['skipped'], 'message' => $failure->getMessage()];
			}
		}
		$this->state()->record('sync', $result);
		return $result;
	}
}
