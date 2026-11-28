<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\Validation\InvalidField;

/** The retention and packet selection settings for one monitored interface. */
final readonly class CaptureOptions {
	public const array RETENTION_DAYS = [5, 10, 15, 20, 30, 60, 90];
	public const array FILTER_MODES = ['none', 'link-local', 'link-local-unique', 'custom'];
	public const int MAX_FILTER_BYTES = 100;
	private const string LINK_LOCAL_FILTER = 'not net 169.254.0.0/16 and not net fe80::/10';

	private function __construct(
		public bool $notifications,
		public int $retentionDays,
		public string $filterMode,
		public string $customFilter,
	) {}

	public static function defaults(): self {
		return new self(false, 30, 'link-local-unique', '');
	}

	/** Receives typed fields from the package form contract. */
	public static function fromFields(bool $notifications, int $retentionDays, string $filterMode, string $customFilter): self {
		if (!in_array($retentionDays, self::RETENTION_DAYS, true)) {
			throw new InvalidField('retentionDays', 'Select a supported record expiration.');
		}
		if (!in_array($filterMode, self::FILTER_MODES, true)) {
			throw new InvalidField('filterMode', 'Select a supported packet filter.');
		}
		if ($filterMode !== 'custom') {
			return new self($notifications, $retentionDays, $filterMode, '');
		}
		if (strlen($customFilter) > self::MAX_FILTER_BYTES || preg_match('/[^\x20-\x7e]/', $customFilter)) {
			throw new InvalidField('customFilter', 'Use a single printable filter expression up to 100 bytes.');
		}
		$expression = trim($customFilter);
		if ($expression === '') {
			throw new InvalidField('customFilter', 'Enter a packet filter expression.');
		}
		return new self($notifications, $retentionDays, $filterMode, $expression);
	}

	/** Pass the expression as one argument to the native parser. */
	public function expression(): ?string {
		return match ($this->filterMode) {
			'none' => null,
			'link-local' => self::LINK_LOCAL_FILTER,
			'link-local-unique' => self::LINK_LOCAL_FILTER . ' and not net fc00::/7',
			'custom' => $this->customFilter,
		};
	}
}
