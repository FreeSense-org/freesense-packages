<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;

/** The objects a form can refer to: lists and maps of this package, interface roles and gateways of the system. */
final readonly class Context {
	/** @param array<string,string> $interfaces role => device; @param list<string> $gateways */
	public function __construct(public array $acl = [], public array $prefix = [], public array $routemap = [], public array $routemapSeq = [],
		public array $aspath = [], public array $community = [], public array $neighbor = [], public array $neighborGroup = [],
		public array $bfdProfile = [], public array $bfdPeer = [], public array $interfaces = [], public array $gateways = []) {}

	/** @return list<string> the distinct, non-empty values of one field over the entries of a list form */
	private static function names(DOMDocument $doc, string $form, string $field): array {
		$values = [];
		foreach (Store::read($doc, $form) as $entry) {
			if (isset($entry[$field]) && $entry[$field] !== '') {
				$values[$entry[$field]] = true;
			}
		}
		return array_map('strval', array_keys($values));
	}

	public static function fromDocument(DOMDocument $doc): self {
		$gateways = [];
		foreach ((new DOMXPath($doc))->query('/*/gateways/gateway_item/name') ?: [] as $node) {
			$gateways[] = trim($node->textContent);
		}
		$neighbors = self::names($doc, 'bgpNeighbors', 'peer');
		return new self(
			acl: self::names($doc, 'acls', 'name'), prefix: self::names($doc, 'prefixes', 'name'), routemap: self::names($doc, 'routemaps', 'name'),
			routemapSeq: self::names($doc, 'routemaps', 'seq'), aspath: self::names($doc, 'bgpAspaths', 'name'),
			community: self::names($doc, 'bgpCommunities', 'name'), neighbor: $neighbors,
			neighborGroup: array_values(array_filter($neighbors, static fn(string $peer): bool => !Rules::ip($peer))),
			bfdProfile: self::names($doc, 'bfdProfiles', 'name'), bfdPeer: self::names($doc, 'bfdPeers', 'peer'),
			interfaces: InterfaceBinding::diagnosticAssignments($doc), gateways: $gateways);
	}

	/** @return list<string> the values a reference field of this kind accepts besides the empty value */
	public function choices(string $kind): array {
		return match ($kind) {
			'acl' => $this->acl, 'prefix' => $this->prefix, 'routemap' => $this->routemap, 'aspath' => $this->aspath,
			'community' => [...$this->community, 'internet', 'no-export', 'no-advertise', 'local-as'],
			'neighborgroup' => $this->neighborGroup, 'bfdprofile' => $this->bfdProfile, 'bfdpeer' => [...$this->bfdPeer, 'default'],
			'interface' => array_keys($this->interfaces), 'exitaction' => ['next', ...$this->routemapSeq],
			'nexthop' => ['local', 'unchanged', 'peer-address', ...array_filter($this->neighbor, Rules::ip(...))],
			'routetarget' => [...array_map(static fn(string $name): string => 'gw|' . $name, $this->gateways),
				...array_map(static fn(string $role): string => 'if|' . $role, array_keys($this->interfaces)),
				...array_map(static fn(string $peer): string => 'bgp|' . $peer, array_filter($this->neighbor, Rules::ip(...)))],
			default => [],
		};
	}

	/** Suggestions for the browser: value => label. */
	public function suggestions(string $kind): array {
		$values = $this->choices($kind);
		return array_combine($values, $values);
	}
}
