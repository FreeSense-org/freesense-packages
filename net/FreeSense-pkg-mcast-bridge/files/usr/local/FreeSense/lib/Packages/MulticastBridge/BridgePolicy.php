<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MulticastBridge;

use InvalidArgumentException;

final readonly class BridgePolicy {
	public const QUERIER_MODES = ['quick', 'never', 'delay', 'defer'];
	private array $active;

	public function __construct(bool $enabled, array $channels, public string $igmp = 'quick', public string $mld = 'quick') {
		if (!in_array($igmp, self::QUERIER_MODES, true) || !in_array($mld, self::QUERIER_MODES, true)) {
			throw new InvalidArgumentException('Select a supported IGMP and MLD querier mode.');
		}
		$ports = [];
		$active = [];
		foreach ($channels as $channel) {
			if (!$channel instanceof BridgeChannel || isset($ports[$channel->port])) {
				throw new InvalidArgumentException('Each multicast channel needs its own UDP port.');
			}
			$ports[$channel->port] = true;
			if ($enabled && $channel->enabled) {
				$active[] = $channel;
			}
		}
		$this->active = $active;
	}

	public function roles(): array {
		$roles = [];
		foreach ($this->active as $channel) {
			foreach ($channel->roles() as $role) {
				$roles[$role] = true;
			}
		}
		return array_keys($roles);
	}

	public function configuration(array $devices): ?string {
		if (!$this->active) {
			return null;
		}
		return implode("\n", array_map(static fn(BridgeChannel $channel): string => $channel->section($devices), $this->active));
	}

	public function querierArguments(): array {
		$args = [];
		foreach (['-I' => $this->igmp, '-M' => $this->mld] as $flag => $mode) {
			if ($mode !== 'quick') {
				array_push($args, $flag, $mode);
			}
		}
		return $args;
	}
}
