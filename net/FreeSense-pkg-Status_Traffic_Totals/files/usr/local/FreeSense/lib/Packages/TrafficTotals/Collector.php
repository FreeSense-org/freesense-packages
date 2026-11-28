<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\TrafficTotals;

use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

final readonly class Collector {
	private string $receipt;

	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-traffic-totals')) {
		$this->receipt = $state->directory . '/collector.json';
	}

	private function process(Database $db): SupervisedDaemon {
		return new SupervisedDaemon($this->state, Database::DAEMON, ['--nodaemon', '--sync', '--noadd', '--noremove', '--config', $db->config], 'vnstat');
	}

	private function owned(): ?array {
		if (!is_file($this->receipt)) {
			if (file_exists($this->state->directory . '/child.pid')) {
				throw new RuntimeException('The Traffic Totals child has no configuration receipt.');
			}
			return null;
		}
		$row = json_decode(file_get_contents($this->receipt, length: 513), true);
		if (!is_array($row) || !is_string($row['generation'] ?? null) || !is_string($row['digest'] ?? null)
			|| !preg_match('/\A[0-9a-f]{64}\z/', $row['digest'])) {
			throw new RuntimeException('Invalid Traffic Totals collector receipt.');
		}
		return [$row, $this->process(new Database($row['generation']))];
	}

	public function apply(array $snapshot): void {
		$this->state->exclusive(function () use ($snapshot): void {
			$devices = array_values($snapshot['roleDevices']);
			sort($devices, SORT_STRING);
			$db = new Database($snapshot['generation']);
			$expected = ['generation' => $snapshot['generation'], 'digest' => hash('sha256', json_encode([$snapshot['startDay'], $devices], JSON_THROW_ON_ERROR))];
			$owned = $this->owned();
			if ($owned !== null && $snapshot['enabled'] && $owned[0] === $expected && $owned[1]->pid() !== null
				&& $db->matches($snapshot['startDay'])) {
				$db->confirm();
				return;
			}
			$this->stopOwned($owned);
			if (!$snapshot['enabled']) {
				if (is_dir(Database::ROOT)) {
					if (!is_dir($db->slot)) {
						$db->prepare($snapshot['startDay'], []);
					}
					$db->confirm();
				}
				return;
			}
			$db->prepare($snapshot['startDay'], $devices);
			if ($devices === []) {
				$db->confirm();
				return;
			}
			$process = $this->process($db);
			PrivateFile::replace($this->receipt, json_encode($expected, JSON_THROW_ON_ERROR));
			try {
				$process->start(static fn(int $pid): bool => is_file($db->slot . '/data/vnstat.db'));
				$db->confirm();
			} catch (Throwable $error) {
				$this->stopOwned([$expected, $process]);
				throw $error;
			}
		});
	}

	public function status(): bool {
		return $this->state->exclusive(fn(): bool => ($this->owned()[1] ?? null)?->pid() !== null);
	}

	public function stop(): void {
		$this->state->exclusive(fn() => $this->stopOwned($this->owned()));
	}

	private function stopOwned(?array $owned): void {
		if ($owned === null) {
			return;
		}
		$owned[1]->stop();
		if (!unlink($this->receipt)) {
			throw new RuntimeException('Could not clear the stopped Traffic Totals collector receipt.');
		}
	}
}
