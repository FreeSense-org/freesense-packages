<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use DOMDocument;
use FreeSense\Network\Interfaces\{InterfaceBinding, InterfaceSnapshot};
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Resolve exactly the observed Ethernet links and local addresses the operator reviewed. */
final class LldpLinks {
	public static function review(DOMDocument $doc, array $fields, InterfaceSnapshot $snapshot): array {
		$available = InterfaceBinding::selectableBindings($doc);
		$ports = [];
		foreach ($fields['interfaces'] as $role) {
			$ports[$role] = self::ethernet($available[$role] ?? null, $snapshot, 'interfaces');
		}
		if ($fields['receiveonly']) return ['ports' => $ports, 'chassis' => null, 'management' => null];
		$chassis = self::ethernet($available[$fields['chassis']] ?? null, $snapshot, 'chassis');
		$management = $available[$fields['management']] ?? null;
		if ($management === null) throw new InvalidField('management', 'Select an enabled management interface.');
		try {
			InterfaceBinding::requireLinkFlags($snapshot->devices, $management->device);
		} catch (InvalidArgumentException) {
			throw new InvalidField('management', 'Bring up the selected management interface.');
		}
		$observed = $snapshot->devices[$management->device];
		$addresses = [];
		foreach (['inet' => 'ipaddr', 'inet6' => 'ipaddrv6'] as $family => $field) {
			$value = $management->field($field) ?? '';
			if ($value === '' || $value === 'none') continue;
			$address = IpLiteral::parse($value);
			if ($address === null || str_contains($value,'/') ||
				!($family === 'inet' ? $address->isIpv4Unicast() : $address->isRoutedIpv6())) {
				throw new InvalidField('management', 'Select an interface with a static management address.');
			}
			$found = array_any($observed[$family] ?? [], static fn(array $row): bool =>
				IpLiteral::parse($row['address'])?->selector() === $address->selector() &&
				!array_intersect($row['flags'] ?? [], ['tentative','duplicated','detached','deprecated','temporary']));
			if (!$found) throw new InvalidField('management', 'The configured management address must be present and usable on the selected interface.');
			$addresses[] = $address->selector();
		}
		if (!$addresses) throw new InvalidField('management', 'The management interface needs a usable IPv4 or IPv6 address.');
		return ['ports' => $ports, 'chassis' => $chassis, 'management' => ['device' => $management->device, 'addresses' => $addresses]];
	}

	private static function ethernet(?InterfaceBinding $binding, InterfaceSnapshot $snapshot, string $field): array {
		if ($binding === null) throw new InvalidField($field, 'Select enabled and uniquely assigned interfaces.');
		$device = $binding->device;
		try {
			InterfaceBinding::requireLinkFlags($snapshot->devices, $device, true);
		} catch (InvalidArgumentException) {
			throw new InvalidField($field, 'Select active Ethernet interfaces that support multicast.');
		}
		$row = $snapshot->devices[$device];
		if (isset($row['vlan']) || isset($row['lagg']) || isset($row['ssid']) || preg_match('/^(?:bridge|vlan|lagg|vxlan|wlan|tap|tun)/', $device)) {
			throw new InvalidField($field, 'Select directly attached Ethernet interfaces. Parent or switch-port expansion needs a reviewed mapping.');
		}
		$mac = $row['mac'] ?? '';
		if (!TextFormat::DhcpMac->accepts($mac)) {
			throw new InvalidField($field, 'Each LLDP link needs a usable Ethernet address.');
		}
		return ['device' => $device, 'mac' => $mac];
	}
}
