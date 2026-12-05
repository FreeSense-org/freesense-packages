<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use FreeSense\Config\PrivateFile;

/**
 * The record of who confirmed the raw content of the HAProxy forms. It is a private file outside the configuration, so that a backup, an
 * import, a replica copy or a synchronised configuration cannot carry the confirmation with the content: raw content that arrives that way
 * stays stored but is not rendered until a holder of {@see Raw::GRANT} confirms it on this appliance.
 */
final readonly class RawTrust {
	public function __construct(private string $path = Paths::RAW_TRUST) {}

	/** @return ?array{digest:string,by:string,at:int} */
	private function record(): ?array {
		$text = is_file($this->path) && !is_link($this->path) ? @file_get_contents($this->path, false, null, 0, 4096) : false;
		$record = is_string($text) ? json_decode($text, true) : null;
		return is_array($record) && is_string($record['digest'] ?? null) && is_string($record['by'] ?? null) && is_int($record['at'] ?? null) ? $record : null;
	}

	/** True when there is no raw content, or the content is exactly what a holder confirmed. */
	public function trusted(array $data): bool {
		if (Raw::items($data) === []) {
			return true;
		}
		$record = $this->record();
		return $record !== null && hash_equals($record['digest'], Raw::digest($data));
	}

	public function confirmedBy(): ?string {
		return $this->record()['by'] ?? null;
	}

	public function confirm(array $data, string $by): void {
		$directory = dirname($this->path);
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			throw new \RuntimeException('Cannot create the HAProxy state directory.');
		}
		PrivateFile::replace($this->path, json_encode(['digest' => Raw::digest($data), 'by' => $by, 'at' => time()], JSON_THROW_ON_ERROR) . "\n");
	}
}
