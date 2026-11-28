<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MulticastBridge;

use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/** A single UDP port with its multicast groups and membership directions. */
final readonly class BridgeChannel {
	private const DIRECTIONS = [
		'inbound' => 'inbound-interfaces', 'outbound' => 'outbound-interfaces',
		'static_inbound' => 'static-inbound-interfaces', 'static_outbound' => 'static-outbound-interfaces',
	];
	private array $groups;

	public function __construct(public int $port, string $ipv4, string $ipv6, private array $directions, public bool $enabled = true) {
		if (!PortRange::validPort($port) || ($ipv4 === '' && $ipv6 === '')) {
			throw new InvalidArgumentException('Select a UDP port and at least one multicast group.');
		}
		$groups = [];
		foreach ([4 => $ipv4, 6 => $ipv6] as $family => $address) {
			if ($address === '') {
				continue;
			}
			$ip = IpLiteral::parse($address);
			if ($ip?->version() !== $family || !$ip->isForwardableMulticast()) {
				throw new InvalidArgumentException("Select an IPv$family multicast group with a scope beyond the local link.");
			}
			$groups[$family] = $ip->selector();
		}
		$this->groups = $groups;
		if (array_diff_key($directions, self::DIRECTIONS)) {
			throw new InvalidArgumentException('Unknown multicast interface direction.');
		}
		foreach ($directions as $roles) {
			if (!is_array($roles) || !array_is_list($roles)) {
				throw new InvalidArgumentException('Select an interface list for each direction.');
			}
			$seen = [];
			foreach ($roles as $role) {
				if (!is_string($role) || !InterfaceBinding::validInternalRole($role) || isset($seen[$role])) {
					throw new InvalidArgumentException('Select each internal interface once per direction.');
				}
				$seen[$role] = true;
			}
		}
		$in = array_unique([...($directions['inbound'] ?? []), ...($directions['static_inbound'] ?? [])]);
		$out = array_unique([...($directions['outbound'] ?? []), ...($directions['static_outbound'] ?? [])]);
		if (!$in || !$out || ((count($in) === 1 || count($out) === 1) && array_intersect($in, $out))) {
			throw new InvalidArgumentException('Select distinct inbound and outbound paths.');
		}
	}

	public function roles(): array {
		return array_values(array_unique(array_merge(...array_values($this->directions))));
	}

	/** Resolve every selected role from the same validated assignment snapshot. */
	public function section(array $devices): string {
		$lines = ["[{$this->port}]"];
		foreach ($this->groups as $family => $address) {
			$lines[] = "ipv$family-address = $address";
		}
		$owners = [];
		foreach (self::DIRECTIONS as $key => $directive) {
			$names = [];
			$roles = $this->directions[$key] ?? [];
			// A static list controls subscription. The daemon still needs an explicit list of allowed directions.
			if ($key === 'inbound' || $key === 'outbound') {
				$roles = array_unique([...$roles, ...($this->directions['static_' . $key] ?? [])]);
			}
			foreach ($roles as $role) {
				$name = $devices[$role] ?? null;
				if (!is_string($name) || !InterfaceBinding::validDevice($name) || ($owners[$name] ?? $role) !== $role) {
					throw new InvalidArgumentException('A multicast interface is missing or ambiguously assigned.');
				}
				$owners[$name] = $role;
				$names[] = $name;
			}
			if ($names) {
				$lines[] = $directive . ' = ' . implode(', ', $names);
			}
		}
		return implode("\n", $lines) . "\n";
	}
}
