<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/** What the background jobs last did, for the Overview page: one small private JSON file with the firewall load and the blocklist refresh. */
final readonly class CrowdSecState {
	public const string DIRECTORY = '/var/db/freesense-crowdsec';
	public const array KEYS = ['firewall', 'sync'];

	public function __construct(private string $directory = self::DIRECTORY) {}

	private function file(): string {
		return $this->directory . '/state.json';
	}

	/** @return array{firewall:?array,sync:?array} */
	public function read(): array {
		$empty = ['firewall' => null, 'sync' => null];
		try {
			$bytes = PrivateFile::read($this->file(), 8192);
		} catch (RuntimeException) {
			return $empty;
		}
		$saved = $bytes === null ? null : json_decode($bytes, true, 8);
		if (!is_array($saved)) return $empty;
		foreach (self::KEYS as $key) {
			$empty[$key] = is_array($saved[$key] ?? null) ? $saved[$key] : null;
		}
		return $empty;
	}

	/** @param array<string,scalar> $result the outcome, kept with its time */
	public function record(string $key, array $result): void {
		if (!in_array($key, self::KEYS, true)) throw new \LogicException('Unknown CrowdSec job.');
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the CrowdSec state directory.');
		}
		$state = $this->read();
		$state[$key] = $result + ['time' => time()];
		PrivateFile::replace($this->file(), json_encode($state, JSON_THROW_ON_ERROR));
	}
}
