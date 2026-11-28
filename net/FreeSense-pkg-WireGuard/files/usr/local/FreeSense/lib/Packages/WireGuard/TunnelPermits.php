<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;

/** Find an explicit, reachable listener and at least one authorized LAN service per allowed peer address. */
final readonly class TunnelPermits {
	private array $aliases;

	public function __construct(private SavedCandidate $active) {
		$this->aliases = $active->input()['tables'] ?? [];
	}

	public function require(DOMDocument $doc, array $tunnel, array $peers, array $devices): array {
		$wan = InterfaceBinding::forRole($doc, 'wan');
		$lan = InterfaceBinding::forRole($doc, 'lan');
		$opt = InterfaceBinding::forRole($doc, $tunnel['role']);
		if ($opt->device !== WireGuardDevice::NAME || ($this->active->ingress?->input[$tunnel['role']]['device'] ?? null) !== $opt->device
			|| ($this->active->ingress?->input['wan']['device'] ?? null) !== $wan->device) {
			throw new ActivationConflict('Confirm WAN and assigned WireGuard OPT rules on their saved devices.');
		}
		$outside = $inside = $networks = [];
		foreach ($peers as $peer) {
			if (isset($peer['endpoint'])) {
				$family = IpLiteral::parse($peer['endpoint'])->version();
				$outside[$family] ??= self::physical($wan, $devices, $family);
			}
			foreach ($peer['allowedIps'] as $allowed) {
				$family = IpLiteral::parse($allowed)->version();
				$inside[$family] ??= self::physical($lan, $devices, $family);
				$networks[$family] ??= $family === 6 ? StaticIpv6::network($inside[$family])
					: LanAddress::network($inside[4] . '/' . $lan->field('subnet'));
			}
		}
		$roaming = null;
		foreach ($peers as $peer) {
			if ($peer['dynamic'] ?? false) {
				$roaming ??= $this->requireRoaming($wan, $devices, $tunnel['listenPort']);
			} else {
				$family = IpLiteral::parse($peer['endpoint'])->version();
				if (!$this->permitted('wan', $peer['endpoint'], $peer['endpointPort'], $outside[$family], $tunnel['listenPort'], 'udp')) {
					throw new ActivationConflict('The confirmed policy needs an explicit WAN UDP listener permit from each peer endpoint.');
				}
				if ($family === 4 && $this->redirected($peer['endpoint'], $peer['endpointPort'], $tunnel['listenPort'])) {
					throw new ActivationConflict('A confirmed UDP port forward overlaps the WireGuard listener.');
				}
			}
			foreach ($peer['allowedIps'] as $host) {
				$family = IpLiteral::parse($host)->version();
				if (!$this->inner($tunnel['role'], IpLiteral::parse($host)->selector(), $inside[$family], $networks[$family])) {
					throw new ActivationConflict('The confirmed OPT policy needs an explicit peer-to-LAN service permit.');
				}
			}
		}
		return $roaming ?? [];
	}

	private function redirected(string $source, ?int $sourcePort, int $port): bool {
		$forwards = $this->active->forwards;
		foreach ($forwards?->input['entries'] ?? [] as $fields) {
			$row = PortForward::fromFields($fields);
			if ($row->publicVip !== null || !in_array('udp', $row->protocols(), true)) continue;
			$ranges = $forwards->selectors;
			if (!array_any($ranges->publicPorts($row,'udp'), static fn(array $r): bool => $r[0] <= $port && $r[1] >= $port)) continue;
			if ($sourcePort !== null && !array_any($ranges->sourcePorts($row,'udp'), static fn(array $r): bool => $r[0] <= $sourcePort && $r[1] >= $sourcePort)) continue;
			$remote = $row->sourceAddress();
			$origins = str_starts_with($remote,'@') ? $ranges->input['addresses'][substr($remote,1)] : [$remote];
			if ($source === 'any' || array_any($origins, fn(string $origin): bool => $this->contains($origin, $source))) return true;
		}
		return false;
	}

	private function requireRoaming(InterfaceBinding $wan, array $devices, int $port): array {
		$sources = [];
		foreach ([4=>'ipaddr', 6=>'ipaddrv6'] as $family=>$field) {
			$host = IpLiteral::parse($wan->field($field) ?? '');
			if ($host === null || $host->prefix !== null || $host->version() !== $family) continue;
			$approved = [];
			foreach ($this->active->rules as $row) {
				if (($row['family'] ?? 'inet') !== ($family === 4 ? 'inet' : 'inet6') || !in_array($row['protocol'] ?? 'any', ['any','udp','tcp/udp'], true)
					|| !$this->contains($row['destination'], $host->selector()) || !$this->port($row, 'destination', $port)) continue;
				$role = $row['interface'] ?? 'lan';
				$floating = ($row['traffic'] ?? null) === 'floating';
				if ($floating) {
					if (!($row['quick'] ?? false) || ($row['direction'] ?? 'any') === 'out' || $row['action'] === 'match') continue;
					$roles = $row['interfaces'] ?? [];
					if ($roles && !array_any($roles, fn(string $r): bool => $r === 'wan' || isset($this->active->groups?->input[$r]['wan']))) continue;
				} elseif (isset($row['traffic']) || ($role !== 'wan' && !isset($this->active->groups?->input[$role]['wan']))) continue;
				$approved[] = $row;
			}
			foreach ($approved as $index=>$row) {
				$source = $row['source'];
				if (($row['interface'] ?? '') !== 'wan' || isset($row['traffic']) || $row['action'] !== 'pass'
					|| ($row['protocol'] ?? '') !== 'udp' || $row['destination'] !== $host->selector() || ($row['destination_port'] ?? null) !== $port
					|| array_intersect_key($row,array_flip(['tagged','source_port','source_port_alias','destination_port_end']))
					|| ($source !== 'any' && IpLiteral::parse($source) === null)) continue;
				foreach ($approved as $earlier=>$other) {
					if ($earlier >= $index && ($other['traffic'] ?? null) !== 'floating') continue;
					if ($other['action'] === 'pass' && ($other['interface'] ?? '') === 'wan' && ($other['protocol'] ?? '') === 'udp'
						&& $other['destination'] === $host->selector() && ($other['destination_port'] ?? null) === $port
						&& !isset($other['destination_port_end'])) continue;
					if ($source === 'any' || $this->contains($other['source'], $source)) continue 2;
				}
				if ($family === 4 && $this->redirected($source, null, $port)) continue;
				if (!isset($sources[$family])) self::physical($wan, $devices, $family);
				$sources[$family][] = $source;
			}
		}
		if ($sources) return $sources;
		throw new ActivationConflict('Confirm a WAN UDP rule for the exact local listening address and port with an unrestricted remote source port.');
	}

	private static function physical(InterfaceBinding $binding, array $devices, int $family): string {
		$host = $binding->field($family === 4 ? 'ipaddr' : 'ipaddrv6');
		$literal = IpLiteral::parse($host ?? '');
		if ($literal !== null && $literal->prefix === null && $literal->version() === $family) {
			$host = $literal->selector();
			foreach ($devices[$binding->device][$family === 4 ? 'inet' : 'inet6'] ?? [] as $row) {
				if ($row['address'] === $host && ($family === 4 || ($row['prefix'] === 64 && $row['flags'] === []))) return $host;
			}
		}
		throw new ActivationConflict('Confirm the selected static System address before applying WireGuard.');
	}

	private function inner(string $role, string $host, string $lanIp, string $network): bool {
		$v6 = str_contains($host, ':');
		foreach ($this->active->rules as $row) {
			$destination = $row['destination'];
			$ip = IpLiteral::parse($destination);
			if (($row['interface'] ?? 'lan') !== $role || $row['action'] !== 'pass' || ($row['family'] ?? 'inet') !== ($v6 ? 'inet6' : 'inet')
				|| isset($row['traffic']) || !isset($row['destination_port']) || ($row['destination_port_end'] ?? null) !== null
				|| $ip === null || $ip->prefix !== null || $ip->selector() === $lanIp || ($v6
					? (!$ip->isRoutedIpv6() || !$ip->overlaps(IpLiteral::parse($network)) || !IpLiteral::parse($destination . '/64')->isRoutedHost64())
					: !LanAddress::isHostOnNetwork($destination, $network))) {
				continue;
			}
			foreach (['tcp','udp'] as $protocol) {
				if ($this->permitted($role, $host, $row['source_port'] ?? 49152, $destination, $row['destination_port'], $protocol)) {
					return true;
				}
			}
		}
		return false;
	}

	/** Earlier ordinary quick rules decide the tuple. A broader first match cannot stand in for the required service grant. */
	private function permitted(string $role, string $source, int $sourcePort, string $destination, int $port, string $protocol): bool {
		foreach ($this->active->rules as $row) {
			if (($row['interface'] ?? 'lan') !== $role || isset($row['traffic']) || ($row['family'] ?? 'inet') !== (str_contains($source, ':') ? 'inet6' : 'inet')
				|| !in_array($row['protocol'] ?? 'any', ['any','tcp/udp',$protocol], true)
				|| !$this->contains($row['source'], $source) || !$this->contains($row['destination'], $destination)
				|| !$this->port($row, 'source', $sourcePort) || !$this->port($row, 'destination', $port)) {
				continue;
			}
			$site = str_contains($source, '/');
			return $row['action'] === 'pass' && !isset($row['tagged'])
				&& (!$site || IpLiteral::parse($row['source'])?->selector() === $source)
				&& !isset($row['source_port_alias']) && IpLiteral::parse($row['destination'])?->selector() === IpLiteral::parse($destination)?->selector()
				&& ($row['destination_port'] ?? null) === $port && !isset($row['destination_port_end'])
				&& ($row['protocol'] ?? 'any') !== 'any';
		}
		return false;
	}

	private function contains(string $selector, string $host): bool {
		if ($selector === 'any') {
			return true;
		}
		$literals = str_starts_with($selector, '@') ? ($this->aliases[substr($selector, 1)] ?? []) : [$selector];
		$address = IpLiteral::parse($host);
		return array_any($literals, static fn(string $item): bool => IpLiteral::parse($item)?->overlaps($address) === true);
	}

	private function port(array $row, string $field, int $port): bool {
		$first = $row[$field . '_port'] ?? 1;
		$last = $row[$field . '_port_end'] ?? ($row[$field . '_port'] ?? 65535);
		return $first <= $port && $port <= $last;
	}
}
