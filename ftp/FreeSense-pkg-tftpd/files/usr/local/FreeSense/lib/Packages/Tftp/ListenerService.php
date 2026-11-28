<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\LocalAddresses;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

final readonly class ListenerService {
	private PrivateServiceState $state;
	private ListenerProcess $process;
	private Closure $addresses;

	public function __construct(string $directory = '/var/run/freesense-tftp', string $binary = '/usr/local/libexec/in.tftpd',
		string $root = '/tftpboot', ?Closure $addresses = null) {
		$this->state = new PrivateServiceState($directory);
		$this->process = new ListenerProcess($directory, $binary, $root);
		$this->addresses = $addresses ?? LocalAddresses::observed(...);
	}

	public function stop(): void {
		$this->state->exclusive($this->process->stop(...));
	}

	public function active(): ?ListenerPolicy {
		return $this->state->exclusive($this->process->active(...));
	}

	public function apply(ListenerPolicy $desired): void {
		$this->state->exclusive(function () use ($desired): void {
			$file = $this->state->directory . '/confirmed.json';
			$prior = is_file($file) ? $this->process->receipt('confirmed') : null;
			if ($desired->fields['enabled']) {
				$desired->requireLocal(($this->addresses)());
				if ($prior?->fields === $desired->fields && $this->process->active()?->fields === $desired->fields) {
					return;
				}
			}
			$this->process->stop();
			if (!$desired->fields['enabled'] && $prior?->fields === $desired->fields) {
				return;
			}
			try {
				if ($desired->fields['enabled']) {
					$this->process->start($desired);
				}
				PrivateFile::replace($file, json_encode($desired->fields, JSON_THROW_ON_ERROR));
			} catch (Throwable $failure) {
				$this->process->stop();
				if ($prior !== null && $prior->fields['enabled']) {
					try {
						$prior->requireLocal(($this->addresses)());
						$this->process->start($prior);
					} catch (Throwable $recovery) {
						throw new RuntimeException('TFTP apply failed and the previous listener could not be restored.', previous: $recovery);
					}
					throw new RuntimeException('TFTP apply failed. The previous listener was restored.', previous: $failure);
				}
				throw new RuntimeException('TFTP apply failed. The listener is stopped.', previous: $failure);
			}
		});
	}
}
