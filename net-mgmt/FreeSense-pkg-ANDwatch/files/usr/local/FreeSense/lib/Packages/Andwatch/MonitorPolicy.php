<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;

/** An ordered set of monitored roles and the device each role resolved to when saved. */
final readonly class MonitorPolicy {
	private function __construct(
		public bool $enabled,
		public array $options,
		public array $bindings,
	) {}

	public static function empty(): self {
		return new self(false, [], []);
	}

	/** Reconstruct a draft without replacing its saved bindings. */
	public static function restore(bool $enabled, array $rows, array $bindings): self {
		$options = [];
		foreach ($rows as $row) {
			$role = $row['role'];
			if (isset($options[$role])) {
				throw new InvalidField('interfaces', 'Saved monitor roles must be unique.');
			}
			$options[$role] = CaptureOptions::fromFields(
				$row['notifications'], (int) $row['retentionDays'], $row['filterMode'], $row['customFilter'] ?? '',
			);
		}
		if (array_keys($options) !== array_keys($bindings) || count(array_unique($bindings, SORT_REGULAR)) !== count($bindings)) {
			throw new InvalidField('interfaces', 'Saved interface bindings do not match the monitor roles.');
		}
		foreach ($bindings as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
				throw new InvalidField('interfaces', 'Invalid saved monitor device.');
			}
		}
		return new self($enabled, $options, $bindings);
	}

	public function rows(): array {
		$rows = [];
		foreach ($this->options as $role => $options) {
			$row = ['role' => $role, 'notifications' => $options->notifications,
				'retentionDays' => (string) $options->retentionDays, 'filterMode' => $options->filterMode];
			if ($options->filterMode === 'custom') {
				$row['customFilter'] = $options->customFilter;
			}
			$rows[] = $row;
		}
		return $rows;
	}

	/** The shared form validator supplies typed records with one row per selected role. */
	public static function draft(bool $enabled, array $rows, DOMDocument $document): self {
		if ($enabled && $rows === []) {
			throw new InvalidField('interfaces', 'Select an assigned interface to monitor.');
		}
		$assignments = InterfaceBinding::internalAssignments($document);
		$bindings = [];
		foreach ($rows as $row) {
			$role = $row['role'];
			if (!isset($assignments[$role]) || isset($bindings[$role])) {
				throw new InvalidField('interfaces', 'Select each enabled assigned interface once.');
			}
			$bindings[$role] = $assignments[$role];
		}
		return self::restore($enabled, $rows, $bindings);
	}

	public function requireUnchangedBindings(DOMDocument $document): void {
		if (!$this->enabled) {
			return;
		}
		$current = InterfaceBinding::internalAssignments($document);
		foreach ($this->bindings as $role => $device) {
			if (($current[$role] ?? null) !== $device) {
				throw new InvalidField('interfaces', 'A monitored interface changed. Review the assignments and save again.');
			}
		}
	}
}
