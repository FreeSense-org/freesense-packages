<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use FreeSense\Config\PrivateFile;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** Reserve exactly one kernel clone and refuse to operate on a replacement with the same name. */
final readonly class WireGuardDevice {
	public const string NAME = TunnelCatalog::DEVICE;

	public function __construct(private PrivateServiceState $state, private SystemFacts $facts = new SystemInfo()) {}

	/** System may prepare an assigned OPT rule while this one verified device has no active networking. */
	public static function requirePreparedIngress(): void {
		$directory = '/var/run/freesense-wireguard';
		if (!is_dir($directory)) {
			throw new RuntimeException('The WireGuard device has no prepared reservation.');
		}
		$state = new PrivateServiceState($directory);
		$state->exclusive(static function () use ($state): void {
			$device = new self($state);
			$owner = $device->owner();
			$link = (new SnapshotCollector())->collect(self::NAME)->devices[self::NAME] ?? null;
			if ($owner === null || $link === null || array_intersect(['UP','LOOPBACK'], $link['flags']) !== [] || WireGuardStatus::peers() !== []) {
				throw new RuntimeException('Only a reserved, inactive WireGuard device may be prepared for filtering.');
			}
			if ($device->parked($owner)) return;
			if ($link['inet'] !== [] || $link['inet6'] !== [] || self::command(['/usr/bin/wg','show',self::NAME,'listen-port']) !== '0'
				|| self::command(['/usr/bin/wg','show',self::NAME,'public-key']) !== '(none)') {
				throw new RuntimeException('The unstarted WireGuard reservation has unexpected network settings.');
			}
		});
	}

	/** The System route manager already holds the config lock; never take the service lock from its inner validation. */
	public static function requireRoutingOwner(): void {
		try {
			$device = new self(new PrivateServiceState('/var/run/freesense-wireguard'));
			if ($device->owner() !== null) return;
		} catch (RuntimeException) {
			// A foreign clone, missing receipt or failed native identity read grants no route authority.
		}
		throw new \DomainException('The approved WireGuard gateway requires its owned tunnel device.');
	}

	public static function command(array $argv): string {
		$result = CommandOutput::read($argv, 262144);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The native WireGuard operation failed.');
		}
		return trim($result->stdout);
	}

	public function present(): bool {
		return in_array(self::NAME, array_column($this->facts->interfaces(), 'name'), true);
	}

	/** @return array<string,mixed>|null the kernel's row for the WireGuard device */
	private function row(): ?array {
		foreach ($this->facts->interfaces() as $row) {
			if (($row['name'] ?? null) === self::NAME) {
				return $row;
			}
		}
		return null;
	}

	private function index(): int {
		$index = $this->row()['index'] ?? null;
		if (!is_int($index) || $index < 1) {
			throw new RuntimeException('The WireGuard interface index is unavailable.');
		}
		return $index;
	}

	private function marked(string $marker): bool {
		$row = $this->row();
		return $row !== null && ($row['description'] ?? null) === 'FreeSense WireGuard ' . $marker
			&& preg_match('/\Awg[0-9]+\z/', (string)($row['drivername'] ?? '')) === 1;
	}

	public function owner(): ?array {
		if (!$this->present()) {
			return null;
		}
		$file = $this->state->directory . '/owner.json';
		$receipt = self::record($file);
		if ($receipt === null || ($receipt['device'] ?? null) !== self::NAME
			|| !preg_match('/\A[0-9a-f]{32}\z/', $receipt['marker'] ?? '')
			|| ($receipt['index'] ?? null) !== $this->index() || !$this->marked($receipt['marker'])) {
			throw new RuntimeException('The existing WireGuard interface belongs to another owner.');
		}
		return $receipt;
	}

	public static function record(string $path, int $maxBytes = 1024): ?array {
		clearstatcache(true, $path);
		if (!file_exists($path) && !is_link($path)) {
			return null;
		}
		$stat = lstat($path);
		if (!is_array($stat) || ($stat['mode'] & 0170777) !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1 || $stat['size'] > $maxBytes) {
			throw new RuntimeException('Invalid WireGuard runtime receipt.');
		}
		return json_decode(file_get_contents($path), true, 8, JSON_THROW_ON_ERROR);
	}

	public function prepare(): void {
		$pending = $this->state->directory . '/preparing.json';
		$intent = self::record($pending);
		if ($intent === null) {
			if ($this->owner() !== null) {
				return;
			}
			$intent = ['marker' => bin2hex(random_bytes(16))];
			PrivateFile::replace($pending, json_encode($intent, JSON_THROW_ON_ERROR));
		}
		$marker = $intent['marker'] ?? null;
		if (!is_string($marker) || !preg_match('/\A[0-9a-f]{32}\z/', $marker)) {
			throw new RuntimeException('Invalid pending WireGuard reservation.');
		}
		if (!$this->present()) {
			self::command(['/sbin/ifconfig', 'wg', 'create', 'name', self::NAME, 'description', "FreeSense WireGuard $marker"]);
		}
		if (!$this->marked($marker)) {
			throw new RuntimeException('The reserved WireGuard device name was reused.');
		}
		$receipt = ['device' => self::NAME, 'marker' => $marker, 'index' => $this->index()];
		PrivateFile::replace($this->state->directory . '/owner.json', json_encode($receipt, JSON_THROW_ON_ERROR));
		unlink($pending);
	}

	public function parked(array $owner): bool {
		$record = self::record($this->state->directory . '/parked.json');
		return ($record['owner'] ?? null) === $owner && ($record['public'] ?? null) === hash('sha256', self::command(['/usr/bin/wg','show',self::NAME,'public-key']));
	}

	public function resume(): void {
		$file = $this->state->directory . '/parked.json';
		if (self::record($file) !== null && !unlink($file)) throw new RuntimeException('Could not release the offline tunnel receipt.');
	}

	/** Withdraw forwarding while retaining the assigned device and independently approved routing entries. */
	public function withdrawPeers(): void {
		$owner = $this->owner();
		if ($owner === null) return;
		self::command(['/sbin/ifconfig', self::NAME, 'down']);
		$args = ['/usr/bin/wg', 'set', self::NAME, 'private-key', '/dev/null'];
		foreach (WireGuardStatus::peers() as $key) array_push($args, 'peer', $key, 'remove');
		self::command($args);
		// FreeBSD can retain the configured identity on an inactive interface. The native UDP listener is down.
		$public = self::command(['/usr/bin/wg','show', self::NAME, 'public-key']);
		PrivateFile::replace($this->state->directory . '/parked.json', json_encode(['owner'=>$owner, 'public'=>hash('sha256', $public)], JSON_THROW_ON_ERROR));
	}

	public function stop(): void {
		if (self::record($this->state->directory . '/preparing.json') !== null && $this->present()) {
			$this->prepare();
		}
		if ($this->owner() !== null) {
			self::command(['/sbin/ifconfig', self::NAME, 'destroy']);
		}
		foreach (['active.json','owner.json','preparing.json','parked.json'] as $name) {
			$path = $this->state->directory . '/' . $name;
			if (is_file($path) && !unlink($path)) {
				throw new RuntimeException('Could not release the WireGuard reservation.');
			}
		}
	}
}
