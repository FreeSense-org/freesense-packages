<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Network\Interfaces\StaticIpv6;
use InvalidArgumentException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/** The saved System assignments reviewed with a tunnel edit; live use is confirmed by the service. */
final readonly class TunnelTopology {
	private function __construct(public array $links, public array $roles, public array $ipv6, public ?StaticIpv6 $routing6) {}

	public static function fromDocument(DOMDocument $doc): self {
		$links = $roles = $ipv6 = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			$link = ['device'=>$binding->device, 'address'=>$binding->field('ipaddr'), 'prefix'=>$binding->field('subnet'),
				'gateway'=>$binding->field('upstream4'), 'gatewaySelection'=>$binding->field('gateway')];
			if ($role !== 'lan' && $role !== 'wan' && $binding->device === TunnelCatalog::DEVICE
				&& in_array($link['address'], [null, '', 'none'], true) && $link['prefix'] === null
				&& $link['gateway'] === null && $link['gatewaySelection'] === null
				&& in_array($binding->field('ipaddrv6'), [null, '', 'none'], true) && $binding->field('subnetv6') === null
				&& $binding->field('upstream6') === null && $binding->field('gatewayv6') === null) {
				$roles[] = $role;
			}
			$ipv6[$role] = ['address'=>$binding->field('ipaddrv6'), 'prefix'=>$binding->field('subnetv6'),
				'gateway'=>$binding->field('upstream6'), 'gatewaySelection'=>$binding->field('gatewayv6')];
			$links[$role] = $link;
		}
		ksort($links, SORT_STRING);
		ksort($ipv6, SORT_STRING);
		try {
			$routing = StaticIpv6::fromDocument($doc);
		} catch (InvalidArgumentException) {
			$routing = null;
		}
		return new self($links, $roles, $ipv6, $routing);
	}

	public function requireTunnel(TunnelCatalog $catalog, bool $bindingRequired = true): void {
		$tunnel = $catalog->tunnel;
		if ($tunnel === null) {
			return;
		}
		if ($bindingRequired && !in_array($tunnel['role'], $this->roles, true)) {
			throw new InvalidField('role', 'Assign the tunnel device to one enabled OPT interface without another IPv4 owner.');
		}
		$prefixes = TunnelAddresses::prefixes($tunnel);
		$sites = array_map(IpLiteral::parse(...), array_keys(TunnelAddresses::sites($catalog->peers)));
		$enabledPeers = TunnelCatalog::enabledPeers($catalog->peers);
		if ($catalog->usesIpv6(true) && $this->routing6 === null) {
			throw new InvalidField('address', 'Configure System static IPv6 on LAN and WAN before using IPv6 in WireGuard.');
		}
		foreach ([4=>$this->links, 6=>$this->ipv6] as $family=>$links) {
			$prefix = isset($prefixes[$family]) ? IpLiteral::parse($prefixes[$family]) : null;
			foreach ($links as $role=>$link) {
				if ($role === $tunnel['role']) continue;
				$linkNetwork = IpLiteral::parse(($link['address'] ?? '') . '/' . ($link['prefix'] ?? ''));
				if ($linkNetwork === null || $linkNetwork->version() !== $family) continue;
				if ($prefix?->overlaps($linkNetwork)) {
					throw new InvalidField('address', 'The tunnel prefix overlaps an assigned network.');
				}
				if (array_any($sites, static fn(IpLiteral $site): bool => $site->overlaps($linkNetwork))) {
					throw new InvalidField('allowedIps', 'A routed site overlaps an assigned System network.');
				}
				foreach (array_column($enabledPeers, 'endpoint') as $endpoint) {
					$end = IpLiteral::parse($endpoint);
					if ($end?->version() === $family && ($end->selector() === IpLiteral::parse($link['address'])->selector()
						|| ($role !== 'wan' && $linkNetwork->overlaps($end)))) {
						throw new InvalidField('endpoint', 'Choose a remote endpoint reachable through the outside link.');
					}
				}
			}
		}
	}
}
