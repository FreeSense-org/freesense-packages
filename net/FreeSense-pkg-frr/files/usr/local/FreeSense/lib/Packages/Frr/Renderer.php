<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

/**
 * Writes the integrated `frr.conf` from the stored forms. Pure: every input is a parameter, so a fixture decides the result.
 * The rendering follows the pinned Development 1.2 package, its section order included; a value that does not pass its rule
 * is left out, as there.
 */
final class Renderer {
	private const array DAEMONS = ['frr' => ['zebra', 'mgmtd', 'staticd'], 'bfd' => ['bfdd'], 'bgp' => ['bgpd'], 'ospf' => ['ospfd'], 'ospf6' => ['ospf6d'], 'rip' => ['ripd']];
	private const array BGP_FAMILIES = ['ipv4 unicast', 'ipv6 unicast'];

	/** @var array<string,string> */
	private array $interfaces = [];
	/** @var array<string,array<string,string>> */
	private array $descriptions = [];
	private string $zebraExtra = '';

	/**
	 * @param array<string,array> $data form id => stored record or list
	 * @param array<string,string> $devices interface role => kernel device
	 * @param array<string,string> $raw daemon => raw configuration that replaces the assisted one
	 * @param array<string,array{string,int}> $addresses interface role => [IPv4 address, prefix length] of static addresses
	 * @param array<string,string> $gateways gateway name => address
	 */
	public function __construct(private readonly array $data, private readonly array $devices, private readonly array $raw = [],
		private readonly string $hostname = 'freesense.localdomain', private readonly array $addresses = [], private readonly array $gateways = []) {}

	private static function on(array $record, string $key): bool {
		return ($record[$key] ?? '') !== '';
	}

	private static function set(array $record, string $key): bool {
		return ($record[$key] ?? '') !== '' && $record[$key] !== 'none';
	}

	private static function seqSort(array $rows): array {
		usort($rows, static fn(array $a, array $b): int => (int)($a['seq'] ?? 0) <=> (int)($b['seq'] ?? 0));
		return $rows;
	}

	private function record(string $id): array {
		return $this->data[$id] ?? [];
	}

	/** Names of the daemons the master switch and the per-daemon switches enable, in `frr_daemons` order. */
	public function daemons(): array {
		if (!self::on($this->record('global'), 'enable')) {
			return [];
		}
		$enabled = [];
		foreach (self::DAEMONS as $form => $names) {
			if ($form === 'frr' || self::on($this->record($form), 'enable') || ($this->raw[self::RAW[$form] ?? ''] ?? '') !== '') {
				$enabled = [...$enabled, ...$names];
			}
		}
		return $enabled;
	}

	private const array RAW = ['bfd' => 'bfdd', 'bgp' => 'bgpd', 'ospf' => 'ospfd', 'ospf6' => 'ospf6d', 'rip' => 'ripd'];

	/** Extra daemon arguments (`-M snmp`, `-M rpki`) per daemon, from the SNMP AgentX and RPKI switches. */
	public function modules(): array {
		$modules = [];
		foreach (self::DAEMONS as $form => $names) {
			$flags = self::on($this->record($form === 'frr' ? 'global' : $form), 'enablesnmpagentx') ? ['snmp'] : [];
			if ($form === 'bgp' && self::on($this->record('bgp'), 'enablerpki')) {
				$flags[] = 'rpki';
			}
			if ($flags !== []) {
				$modules[$names[0]] = implode(' ', array_map(static fn(string $module): string => '-M ' . $module, $flags));
			}
		}
		return $modules;
	}

	// ---------------------------------------------------------------------------------------------------------------- lists

	private static function aclHost(string $address, bool $any, string $type): string {
		if ($any) {
			return 'any';
		}
		if (Rules::network($address, 4) && in_array($type, ['standard', 'extended'], true)) {
			[$ip, $length] = explode('/', $address);
			$mask = (int)$length === 0 ? 0 : (0xFFFFFFFF << (32 - (int)$length)) & 0xFFFFFFFF;
			return long2ip(ip2long($ip) & $mask) . ' ' . long2ip(~$mask & 0xFFFFFFFF);
		}
		if (in_array($type, ['standard', 'extended'], true)) {
			return Rules::ipv4($address) ? 'host ' . $address : '';
		}
		return $type === 'zebra' && Rules::network($address) ? $address : '';
	}

	private static function byName(array $lists): array {
		usort($lists, static fn(array $a, array $b): int => [$a['name'] ?? '', (int)($a['seq'] ?? 0)] <=> [$b['name'] ?? '', (int)($b['seq'] ?? 0)]);
		return $lists;
	}

	private function accessLists(bool $v4, bool $v6): string {
		$out = '';
		foreach (self::byName($this->data['acls'] ?? []) as $acl) {
			$six = strtolower($acl['iptype'] ?? 'ipv4') === 'ipv6';
			if (($six && !$v6) || (!$six && !$v4)) {
				continue;
			}
			$type = $acl['type'] ?? 'zebra';
			$prefix = $type === 'zebra' && $six ? 'ipv6 ' : '';
			foreach (self::seqSort($acl['row'] ?? []) as $line) {
				if (!in_array($line['action'] ?? '', ['permit', 'deny'], true)) {
					continue;
				}
				$spec = self::aclHost($line['source'] ?? '', self::on($line, 'sourceany'), $type);
				if ($type === 'extended') {
					$spec .= ' ' . self::aclHost($line['destination'] ?? '', self::on($line, 'destinationany'), $type);
				}
				if (trim($spec) === '' || !in_array($type, ['standard', 'extended', 'zebra'], true)) {
					continue;
				}
				$out .= $prefix . 'access-list ' . $acl['name'] . (self::on($line, 'seq') ? ' seq ' . $line['seq'] : '') . ' ' . $line['action'] . ' '
					. ($type === 'extended' ? 'ip ' : '') . $spec . ($type === 'zebra' && self::on($line, 'exactmatch') ? ' exact-match' : '') . "\n";
			}
			if (self::on($acl, 'descr')) {
				$out .= $prefix . 'access-list ' . $acl['name'] . ' remark ' . substr($acl['descr'], 0, 100) . "\n";
			}
		}
		return $out === '' ? '' : $out . "!\n";
	}

	private function prefixLists(bool $v4, bool $v6): string {
		$out = '';
		foreach (self::byName($this->data['prefixes'] ?? []) as $list) {
			$six = strtolower($list['iptype'] ?? 'ipv4') === 'ipv6';
			if (($six && !$v6) || (!$six && !$v4)) {
				continue;
			}
			$family = $six ? 'ipv6' : 'ip';
			foreach (self::seqSort($list['row'] ?? []) as $line) {
				if (!in_array($line['action'] ?? '', ['permit', 'deny'], true)) {
					continue;
				}
				$source = self::on($line, 'any') ? 'any' : ($line['source'] ?? '');
				if ($source === '') {
					continue;
				}
				$out .= $family . ' prefix-list ' . $list['name'] . ' ' . (self::on($line, 'seq') ? 'seq ' . $line['seq'] . ' ' : '') . $line['action'] . ' ' . $source
					. (!self::on($line, 'any') && self::on($line, 'ge') ? ' ge ' . $line['ge'] : '') . (!self::on($line, 'any') && self::on($line, 'le') ? ' le ' . $line['le'] : '') . "\n";
			}
			if (self::on($list, 'descr')) {
				$out .= $family . ' prefix-list ' . $list['name'] . ' description ' . substr($list['descr'], 0, 80) . "\n";
			}
		}
		return $out === '' ? '' : $out . "!\n";
	}

	private function asPaths(): string {
		if (!self::on($this->record('bgp'), 'enable')) {
			return '';
		}
		$out = '';
		foreach ($this->data['bgpAspaths'] ?? [] as $path) {
			foreach (self::seqSort($path['row'] ?? []) as $line) {
				if (self::on($line, 'regex') && in_array($line['action'] ?? '', ['permit', 'deny'], true)) {
					$out .= 'bgp as-path access-list ' . $path['name'] . ' ' . $line['action'] . ' ' . $line['regex'] . "\n";
				}
			}
		}
		return $out;
	}

	private function communityLists(): string {
		if (!self::on($this->record('bgp'), 'enable')) {
			return '';
		}
		$out = '';
		foreach ($this->data['bgpCommunities'] ?? [] as $list) {
			$name = $list['name'];
			$numeric = ctype_digit($name);
			$type = $numeric ? ($name > 0 && $name < 100 ? 'standard' : ($name > 99 && $name <= 500 ? 'extended' : '')) : ($list['listtype'] ?? 'standard');
			$label = $numeric ? $name : ($list['listtype'] ?? 'standard') . ' ' . $name;
			foreach (self::seqSort($list['row'] ?? []) as $line) {
				if ($type === 'standard' && Rules::check('communities', $line['community'] ?? '') !== null) {
					continue 2;
				}
				if (in_array($line['action'] ?? '', ['permit', 'deny'], true) && self::on($line, 'community')) {
					$out .= 'bgp community-list ' . $label . ' ' . $line['action'] . ' ' . $line['community'] . "\n";
				}
			}
		}
		return $out;
	}

	private function routeMaps(): string {
		$maps = $this->data['routemaps'] ?? [];
		if ($maps === []) {
			return '';
		}
		usort($maps, static fn(array $a, array $b): int => [$a['name'], (int)$a['seq']] <=> [$b['name'], (int)$b['seq']]);
		$has = fn(string $kind): array => $kind === 'routemap' ? array_column($maps, 'name') : array_column($maps, 'seq');
		$out = '';
		foreach ($maps as $map) {
			if (!in_array($map['action'] ?? '', ['permit', 'deny'], true) || !ctype_digit($map['seq'] ?? '')) {
				continue;
			}
			$out .= 'route-map ' . $map['name'] . ' ' . $map['action'] . ' ' . $map['seq'] . "\n";
			if (self::on($map, 'descr')) {
				$out .= ' description ' . $map['descr'] . "\n";
			}
			if (self::set($map, 'call') && in_array($map['call'], $has('routemap'), true)) {
				$out .= ' call ' . $map['call'] . "\n";
			}
			if (($map['exitaction'] ?? '') === 'next') {
				$out .= " on-match next\n";
			} elseif (self::set($map, 'exitaction') && in_array($map['exitaction'], $has('seq'), true)) {
				$out .= ' on-match goto ' . $map['exitaction'] . "\n";
			}
			$prefixFamily = static function (string $name, array $lists): string {
				foreach ($lists as $list) {
					if ($list['name'] === $name) {
						return strtolower($list['iptype'] ?? 'ipv4') === 'ipv6' ? 'ipv6' : 'ip';
					}
				}
				return '';
			};
			if (self::set($map, 'acl_match')) {
				$family = $prefixFamily($map['acl_match'], $this->data['acls'] ?? []);
				$out .= $family === '' ? '' : ' match ' . $family . ' address ' . $map['acl_match'] . "\n";
			}
			if (self::set($map, 'prefix_match')) {
				$family = $prefixFamily($map['prefix_match'], $this->data['prefixes'] ?? []);
				$out .= $family === '' ? '' : ' match ' . $family . ' address prefix-list ' . $map['prefix_match'] . "\n";
			}
			$out .= match ($map['nexthop_action'] ?? 'none') {
				'match-peer' => self::set($map, 'nexthop_peer') && ($map['nexthop_peer'] === 'local' || Rules::ip($map['nexthop_peer'])) ? ' match peer ' . $map['nexthop_peer'] . "\n" : '',
				'match-acl' => self::set($map, 'nexthop_acl') ? ' match ip next-hop ' . $map['nexthop_acl'] . "\n" : '',
				'match-pl' => self::set($map, 'nexthop_pl') ? ' match ip next-hop prefix-list ' . $map['nexthop_pl'] . "\n" : '',
				'set' => self::set($map, 'nexthop_peer') && in_array($map['nexthop_peer'], ['peer-address', 'unchanged'], true) || Rules::ip($map['nexthop_peer'] ?? '')
					? ' set ip next-hop ' . $map['nexthop_peer'] . "\n" : '',
				default => '',
			};
			$metric = $map['metric_value'] ?? '';
			$out .= match ($map['metric_action'] ?? 'none') {
				'match' => $metric !== '' ? ' match metric ' . $metric . "\n" : '',
				'set' => $metric !== '' ? ' set metric ' . $metric . "\n" : '',
				'settype1' => $metric !== '' ? ' set metric ' . $metric . "\n set metric-type type-1\n" : '',
				'settype2' => $metric !== '' ? ' set metric ' . $metric . "\n set metric-type type-2\n" : '',
				default => '',
			};
			$out .= self::on($map, 'weight') ? ' set weight ' . $map['weight'] . "\n" : '';
			$out .= match ($map['localpref_action'] ?? 'none') {
				'match' => self::on($map, 'localpref_value') ? ' match local-preference ' . $map['localpref_value'] . "\n" : '',
				'set' => self::on($map, 'localpref_value') ? ' set local-preference ' . $map['localpref_value'] . "\n" : '',
				default => '',
			};
			$asValue = $map['aspath_value'] ?? '';
			$out .= match ($map['aspath_action'] ?? 'none') {
				'match' => self::set($map, 'aspath_match') ? ' match as-path ' . $map['aspath_match'] . "\n" : '',
				'setexclude' => Rules::check('aslist', $asValue) === null ? ' set as-path exclude ' . $asValue . "\n" : '',
				'setprepend' => Rules::check('aslist', $asValue) === null ? ' set as-path prepend ' . $asValue . "\n" : '',
				'setprependlast' => ctype_digit($asValue) && $asValue >= 1 && $asValue <= 10 ? ' set as-path prepend last-as ' . $asValue . "\n" : '',
				default => '',
			};
			$out .= match ($map['community_action'] ?? 'none') {
				'match', 'matchexact' => self::set($map, 'community_match')
					? ' match community ' . $map['community_match'] . ($map['community_action'] === 'matchexact' ? ' exact-match' : '') . "\n" : '',
				'set' => self::on($map, 'community_set') && Rules::check('communities', $map['community_set']) === null
					? ' set community ' . $map['community_set'] . (self::on($map, 'community_additive') ? ' additive' : '') . "\n" : '',
				default => '',
			};
			$out .= self::set($map, 'origin_value') && ($map['origin_action'] ?? 'none') === 'set' ? ' set origin ' . $map['origin_value'] . "\n" : '';
			$out .= self::set($map, 'source_proto') ? ' match source-protocol ' . $map['source_proto'] . "\n" : '';
			if (self::on($map, 'tag_value')) {
				$out .= match ($map['tag_action'] ?? 'none') {
					'match' => ' match tag ' . $map['tag_value'] . "\n",
					'set' => ' set tag ' . $map['tag_value'] . "\n",
					default => '',
				};
			}
			$out .= self::set($map, 'rpki_state') ? ' match rpki ' . $map['rpki_state'] . "\n" : '';
		}
		return $out === '' ? '' : $out . "!\n";
	}

	// ---------------------------------------------------------------------------------------------------- static and filters

	private function staticRoutes(): string {
		$nulls = $statics = '';
		foreach ($this->record('global')['row'] ?? [] as $row) {
			$prefix = $row['routevalue'] ?? '';
			if (!Rules::network($prefix)) {
				continue;
			}
			$family = Rules::network($prefix, 4) ? 'ip' : 'ipv6';
			if (self::on($row, 'nullroute')) {
				$nulls .= $family . ' route ' . $prefix . " Null0\n";
				continue;
			}
			[$type, $target] = array_pad(explode('|', $row['routetarget'] ?? '', 2), 2, '');
			$target = match ($type) {
				'gw' => $this->gateways[$target] ?? '',
				'bgp' => Rules::ip($target) ? $target : '',
				'if' => $this->devices[$target] ?? '',
				default => '',
			};
			$statics .= $target === '' ? '' : $family . ' route ' . $prefix . ' ' . str_replace('%', ' ', $target) . "\n";
		}
		return $nulls . $statics;
	}

	private function acceptFilters(): string {
		$v4 = $v6 = '';
		$seq = $seq6 = 10;
		foreach ($this->data['ospfInterfaces'] ?? [] as $conf) {
			[$ip, $length] = $this->addresses[$conf['interface'] ?? ''] ?? ['', 0];
			if ($ip !== '' && self::on($conf, 'acceptfilter')) {
				$mask = $length === 0 ? 0 : (0xFFFFFFFF << (32 - $length)) & 0xFFFFFFFF;
				$v4 .= 'ip prefix-list ACCEPTFILTER seq ' . $seq . ' deny ' . long2ip(ip2long($ip) & $mask) . '/' . $length . "\n";
				$v4 .= 'ip prefix-list ACCEPTFILTER seq ' . ($seq + 10) . ' deny ' . $ip . "/32\n";
				$seq += 20;
			}
		}
		foreach ($this->record('global')['row'] ?? [] as $row) {
			if (!self::on($row, 'acceptfilter') || !self::on($row, 'routevalue')) {
				continue;
			}
			if (Rules::network($row['routevalue'], 4)) {
				$v4 .= 'ip prefix-list ACCEPTFILTER seq ' . $seq . ' deny ' . $row['routevalue'] . "\n";
				$seq += 10;
			} elseif (Rules::network($row['routevalue'], 6)) {
				$v6 .= 'ipv6 prefix-list ACCEPTFILTER6 seq ' . $seq6 . ' deny ' . $row['routevalue'] . "\n";
				$seq6 += 10;
			}
		}
		$out = '';
		if ($v4 !== '') {
			$out .= $v4 . 'ip prefix-list ACCEPTFILTER seq ' . $seq . " permit any\n!\nroute-map ACCEPTFILTER permit 10\n match ip address prefix-list ACCEPTFILTER\n!\n"
				. "ip protocol bgp route-map ACCEPTFILTER\n!\nip protocol ospf route-map ACCEPTFILTER\n!\n";
		}
		if ($v6 !== '') {
			$out .= $v6 . 'ipv6 prefix-list ACCEPTFILTER6 seq ' . $seq6 . " permit any\n!\nroute-map ACCEPTFILTER6 permit 10\n match ipv6 address prefix-list ACCEPTFILTER6\n!\n"
				. "ipv6 protocol bgp route-map ACCEPTFILTER6\n!\nipv6 protocol ospf6 route-map ACCEPTFILTER6\n!\n";
		}
		return $out;
	}

	private function zebra(): string {
		$out = $this->accessLists(true, false) . $this->prefixLists(true, false) . $this->accessLists(false, true) . $this->prefixLists(false, true)
			. $this->asPaths() . $this->communityLists() . $this->routeMaps() . $this->acceptFilters() . $this->zebraExtra;
		return str_ends_with($out, "!\n") ? substr($out, 0, -2) : $out;
	}

	// ------------------------------------------------------------------------------------------------------------ daemons

	private function interface(string $role, string $line, ?string $description = null, string $daemon = ''): void {
		$device = $this->devices[$role] ?? null;
		if ($device === null) {
			return;
		}
		$this->interfaces[$device] = ($this->interfaces[$device] ?? '') . $line;
		if ($description !== null && $description !== '') {
			$this->descriptions[$device][$daemon] = $description;
		}
	}

	private function redistribute(array $conf, string $key, string $source, bool $metrics): string {
		if (!self::on($conf, $key)) {
			return '';
		}
		$line = ' redistribute ' . $source . (self::set($conf, $key . '_routemap') ? ' route-map ' . $conf[$key . '_routemap'] : '')
			. ($metrics && self::set($conf, $key . '_metric') ? ' metric ' . $conf[$key . '_metric'] : '')
			. ($metrics && self::set($conf, $key . '_metrictype') ? ' metric-type ' . $conf[$key . '_metrictype'] : '') . "\n";
		return $line . (self::set($conf, $key . '_distlist') ? ' distribute-list ' . $conf[$key . '_distlist'] . ' out ' . $source . "\n" : '');
	}

	private function active(string $form): ?array {
		$conf = $this->record($form);
		return self::on($this->record('global'), 'enable') && self::on($conf, 'enable') ? $conf : null;
	}

	private function rip(): string {
		if (($this->raw['ripd'] ?? '') !== '') {
			return $this->raw['ripd'];
		}
		$conf = $this->active('rip');
		$passive = [];
		foreach ($this->data['ripInterfaces'] ?? [] as $row) {
			$role = $row['interface'] ?? '';
			$line = '';
			$line .= match ($row['splithorizon'] ?? '') { 'splithorizon' => " ip rip split-horizon\n", 'reversepoison' => " ip rip split-horizon poisoned-reverse\n", default => '' };
			$line .= self::on($row, 'sendbroadcast') ? " ip rip v2-broadcast\n" : '';
			$line .= self::on($row, 'sendversion') ? ' ip rip send version ' . $row['sendversion'] . "\n" : '';
			$line .= self::on($row, 'receiveversion') ? ' ip rip receive version ' . $row['receiveversion'] . "\n" : '';
			if (self::on($row, 'password')) {
				if (($row['authtype'] ?? '') === 'digest') {
					$line .= " ip rip authentication mode md5\n ip rip authentication key-chain RIP_" . $role . "\n";
					$this->zebraExtra .= "!\nkey chain RIP_" . $role . "\n key 1\n  key-string " . $row['password'] . "\n";
				} elseif (($row['authtype'] ?? '') === 'simple') {
					$line .= " ip rip authentication mode text\n ip rip authentication string " . substr($row['password'], 0, 16) . "\n";
				}
			}
			$this->interface($role, $line, $row['descr'] ?? '', 'ripd');
			if (self::on($row, 'passive') && isset($this->devices[$role])) {
				$passive[] = $this->devices[$role];
			}
		}
		if ($conf === null) {
			return '';
		}
		$networks = '';
		foreach ($conf['row'] ?? [] as $row) {
			$networks .= self::on($row, 'routevalue') ? ' network ' . $row['routevalue'] . "\n" : '';
		}
		$out = "router rip\n";
		foreach (['connectedsubnets' => 'connected', 'kernel' => 'kernel', 'bgp' => 'bgp', 'ospf' => 'ospf', 'static' => 'static'] as $key => $source) {
			$out .= $this->redistribute($conf, 'redistribute' . $key, $source, true);
		}
		$out .= self::on($conf, 'redistributedefaultroute') ? " default-information originate\n" : '';
		$out .= self::on($conf, 'ripversion') ? ' version ' . $conf['ripversion'] . "\n" : '';
		foreach ($passive as $device) {
			$out .= ' passive-interface ' . $device . "\n";
		}
		foreach (['in', 'out'] as $direction) {
			if (self::set($conf, $direction . 'offsetlist') && self::on($conf, $direction . 'metricvalue')) {
				$out .= ' offset-list ' . $conf[$direction . 'offsetlist'] . ' ' . $direction . ' ' . $conf[$direction . 'metricvalue'] . "\n";
			}
		}
		$out .= $networks;
		foreach ($this->data['ripNeighbors'] ?? [] as $row) {
			$out .= ' neighbor ' . $row['neighbor'] . "\n";
		}
		return $out;
	}

	private function spf(array $conf): string {
		if (!self::on($conf, 'spfholdtime') && !self::on($conf, 'spfdelay')) {
			return '';
		}
		$hold = self::on($conf, 'spfholdtime') ? (int)$conf['spfholdtime'] : 1000;
		return ' timers throttle spf ' . (self::on($conf, 'spfdelay') ? (int)$conf['spfdelay'] : 200) . ' ' . $hold . ' ' . ($hold * 10) . "\n";
	}

	private function areaTypeLine(string $area, string $type): string {
		return match ($type) {
			'stub' => ' area ' . $area . " stub\n", 'nosum' => ' area ' . $area . " stub no-summary\n",
			'nssa' => ' area ' . $area . " nssa\n", 'nssanosum' => ' area ' . $area . " nssa no-summary\n", default => '',
		};
	}

	private function areaFilters(string $area, array $conf): string {
		$out = '';
		foreach (['exportlist' => 'export-list %s', 'filterlist_out' => 'filter-list prefix %s out', 'filterlist_in' => 'filter-list prefix %s in', 'importlist' => 'import-list %s'] as $key => $format) {
			$out .= self::set($conf, $key) ? ' area ' . $area . ' ' . sprintf($format, $conf[$key]) . "\n" : '';
		}
		return $out;
	}

	private function ospfAreas(array $ospf): string {
		$areas = [];
		foreach ($this->data['ospfAreas'] ?? [] as $area) {
			$areas[$area['area']] = $area;
		}
		$default = $ospf['defaultarea'] ?? '';
		if (!isset($areas[$default])) {
			$areas[$default] = ['area' => $default, 'type' => $ospf['defaultareatype'] ?? 'none'];
		}
		ksort($areas);
		$out = '';
		foreach ($areas as $conf) {
			$area = (string)$conf['area'];
			if ($area === '') {
				continue;
			}
			$out .= $this->areaTypeLine($area, $conf['type'] ?? 'none');
			$out .= self::on($conf, 'defaultcost') ? ' area ' . $area . ' default-cost ' . $conf['defaultcost'] . "\n" : '';
			$out .= self::on($conf, 'shortcut') ? ' area ' . $area . ' shortcut ' . $conf['shortcut'] . "\n" : '';
			$out .= match ($conf['authtype'] ?? '') { 'digest' => ' area ' . $area . " authentication message-digest\n", 'simple' => ' area ' . $area . " authentication\n", default => '' };
			foreach ($conf['row'] ?? [] as $range) {
				if (!self::on($range, 'rangeprefix')) {
					continue;
				}
				$out .= ' area ' . $area . ' range ' . $range['rangeprefix'] . (self::on($range, 'rangenotadvertise') ? ' not-advertise'
					: (self::on($range, 'rangecost') ? ' cost ' . $range['rangecost'] : (self::on($range, 'subprefix') ? ' substitute ' . $range['subprefix'] : ''))) . "\n";
			}
			$out .= $this->areaFilters($area, $conf);
		}
		return $out;
	}

	private function ospf(): string {
		if (($this->raw['ospfd'] ?? '') !== '') {
			return $this->raw['ospfd'];
		}
		$conf = $this->active('ospf');
		$global = $this->record('global');
		$passive = [];
		foreach ($this->data['ospfInterfaces'] ?? [] as $row) {
			$role = $row['interface'] ?? '';
			$line = '';
			$line .= self::on($row, 'networktype') ? ' ip ospf network ' . $row['networktype'] . "\n" : '';
			$line .= self::on($row, 'metric') ? ' ip ospf cost ' . $row['metric'] . "\n" : '';
			if (self::on($row, 'password')) {
				$line .= match ($row['authtype'] ?? '') {
					'digest' => " ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 " . substr($row['password'], 0, 16) . "\n",
					'simple' => " ip ospf authentication\n ip ospf authentication-key " . substr($row['password'], 0, 8) . "\n",
					default => '',
				};
			}
			$line .= ($row['authtype'] ?? '') === 'null' ? " ip ospf authentication null\n" : '';
			$line .= self::on($row, 'routerpriorityelections') ? ' ip ospf priority ' . $row['routerpriorityelections'] . "\n" : '';
			$line .= self::on($row, 'retransmitinterval') ? ' ip ospf retransmit-interval ' . $row['retransmitinterval'] . "\n" : '';
			if (self::on($row, 'minimalhello')) {
				$line .= ' ip ospf dead-interval minimal hello-multiplier ' . $row['minimalhello'] . "\n";
			} else {
				$line .= self::on($row, 'deadtimer') ? ' ip ospf dead-interval ' . $row['deadtimer'] . "\n" : '';
				$line .= self::on($row, 'hellointervalinseconds') ? ' ip ospf hello-interval ' . $row['hellointervalinseconds'] . "\n" : '';
			}
			$line .= self::on($row, 'bfdenable') ? " ip ospf bfd\n" : '';
			$line .= self::on($row, 'mtuignore') ? " ip ospf mtu-ignore\n" : '';
			$area = self::on($row, 'interfacearea') ? $row['interfacearea'] : ($conf['defaultarea'] ?? '');
			$line .= $area !== '' && isset($this->addresses[$role]) ? ' ip ospf area ' . $area . "\n" : '';
			$this->interface($role, $line, $row['descr'] ?? '', 'ospfd');
			if (self::on($row, 'passive') && isset($this->devices[$role])) {
				$passive[] = $this->devices[$role];
			}
		}
		if ($conf === null) {
			return '';
		}
		$out = "router ospf\n";
		$routerId = Rules::ipv4($conf['routerid'] ?? '') ? $conf['routerid'] : ($global['routerid'] ?? '');
		$out .= Rules::ipv4($routerId) ? ' ospf router-id ' . $routerId . "\n" : '';
		$out .= self::on($global, 'logging') && self::on($conf, 'adjacencylog') ? " log-adjacency-changes detail\n" : '';
		foreach (['connectedsubnets' => 'connected', 'kernel' => 'kernel', 'bgp' => 'bgp', 'rip' => 'rip', 'static' => 'static'] as $key => $source) {
			$out .= $this->redistribute($conf, 'redistribute' . $key, $source, true);
		}
		if (self::on($conf, 'redistributedefaultroute')) {
			$out .= ' default-information originate' . (self::on($conf, 'redistributedefaultroute_always') ? ' always' : '')
				. (self::set($conf, 'redistributedefaultroute_routemap') ? ' route-map ' . $conf['redistributedefaultroute_routemap'] : '')
				. (self::on($conf, 'redistributedefaultroute_metric') ? ' metric ' . $conf['redistributedefaultroute_metric'] : '')
				. (self::on($conf, 'redistributedefaultroute_metrictype') ? ' metric-type ' . $conf['redistributedefaultroute_metrictype'] : '') . "\n";
		}
		$out .= $this->spf($conf);
		$out .= self::on($conf, 'rfc1583') ? " ospf rfc1583compatibility\n" : '';
		$out .= self::on($conf, 'opaquelsa') ? " capability opaque\n" : '';
		$out .= self::on($conf, 'writemultiplier') ? ' ospf write-multiplier ' . $conf['writemultiplier'] . "\n" : '';
		$out .= self::on($conf, 'referencebandwidth') ? ' auto-cost reference-bandwidth ' . $conf['referencebandwidth'] . "\n" : '';
		$out .= self::on($conf, 'max_metric_administrative') ? " max-metric router-lsa administrative\n" : '';
		$out .= self::on($conf, 'max_metric_startup') ? ' max-metric router-lsa on-startup ' . $conf['max_metric_startup'] . "\n" : '';
		$out .= self::on($conf, 'max_metric_shutdown') ? ' max-metric router-lsa on-shutdown ' . $conf['max_metric_shutdown'] . "\n" : '';
		$out .= self::on($conf, 'abrtype') && $conf['abrtype'] !== 'cisco' ? ' ospf abr-type ' . $conf['abrtype'] . "\n" : '';
		foreach ($passive as $device) {
			$out .= ' passive-interface ' . $device . "\n";
		}
		foreach ($conf['row'] ?? [] as $row) {
			$area = self::on($row, 'routearea') ? $row['routearea'] : ($conf['defaultarea'] ?? '');
			$out .= self::on($row, 'routevalue') ? ' network ' . $row['routevalue'] . ' area ' . $area . "\n" : '';
		}
		$out .= $this->ospfAreas($conf);
		foreach ($this->data['ospfNeighbors'] ?? [] as $row) {
			$out .= ' neighbor ' . $row['neighbor'] . (self::on($row, 'priority') ? ' priority ' . $row['priority'] : '')
				. (self::on($row, 'pollinginterval') ? ' poll-interval ' . $row['pollinginterval'] : '') . "\n";
		}
		return $out;
	}

	private function ospf6(): string {
		if (($this->raw['ospf6d'] ?? '') !== '') {
			return $this->raw['ospf6d'];
		}
		$conf = $this->active('ospf6');
		$global = $this->record('global');
		foreach ($this->data['ospf6Interfaces'] ?? [] as $row) {
			$line = '';
			foreach (['instanceid' => 'instance-id', 'networktype' => 'network', 'metric' => 'cost', 'deadtimer' => 'dead-interval', 'hellointervalinseconds' => 'hello-interval',
				'routerpriorityelections' => 'priority', 'retransmitinterval' => 'retransmit-interval'] as $key => $keyword) {
				$line .= self::on($row, $key) ? ' ipv6 ospf6 ' . $keyword . ' ' . $row[$key] . "\n" : '';
			}
			$line .= self::on($row, 'passive') ? " ipv6 ospf6 passive\n" : '';
			$line .= self::on($row, 'mtuignore') ? " ipv6 ospf6 mtu-ignore\n" : '';
			$line .= self::on($row, 'bfdenable') ? " ipv6 ospf6 bfd\n" : '';
			$area = self::on($row, 'interfacearea') ? $row['interfacearea'] : ($conf['defaultarea'] ?? '');
			$line .= $area !== '' ? ' ipv6 ospf6 area ' . $area . "\n" : '';
			$this->interface($row['interface'] ?? '', $line, $row['descr'] ?? '', 'ospf6d');
		}
		if ($conf === null) {
			return '';
		}
		$default = $conf['defaultarea'] ?? '';
		$out = "router ospf6\n";
		$routerId = Rules::ipv4($conf['routerid'] ?? '') ? $conf['routerid'] : ($global['routerid'] ?? '');
		$out .= Rules::ipv4($routerId) ? ' ospf6 router-id ' . $routerId . "\n" : '';
		if ($default !== '') {
			$type = ($conf['updatefib'] ?? 'none') === 'stub' ? 'stub' : ($conf['defaultareatype'] ?? 'none');
			$out .= $this->areaTypeLine($default, $type);
		}
		$out .= self::on($global, 'logging') && self::on($conf, 'adjacencylog') ? " log-adjacency-changes detail\n" : '';
		foreach (['connectedsubnets' => 'connected', 'kernel' => 'kernel', 'bgp' => 'bgp', 'static' => 'static'] as $key => $source) {
			$out .= $this->redistribute($conf, 'redistribute' . $key, $source, false);
		}
		$out .= $this->spf($conf);
		$out .= self::on($conf, 'referencebandwidth') ? ' auto-cost reference-bandwidth ' . $conf['referencebandwidth'] . "\n" : '';
		$out .= self::on($conf, 'distance') ? ' distance ' . $conf['distance'] . "\n" : '';
		$distances = '';
		foreach (['distance_external' => 'external', 'distance_interarea' => 'inter-area', 'distance_intraarea' => 'intra-area'] as $key => $keyword) {
			$distances .= self::on($conf, $key) ? ' ' . $keyword . ' ' . $conf[$key] : '';
		}
		$out .= $distances === '' ? '' : ' distance ospf6' . $distances . "\n";
		foreach ($conf['row'] ?? [] as $row) {
			$area = self::on($row, 'routearea') ? $row['routearea'] : $default;
			$out .= self::on($row, 'routevalue') && $area !== '' ? ' area ' . $area . ' range ' . $row['routevalue'] . ' cost ' . (self::on($row, 'routecost') ? $row['routecost'] : '1') . "\n" : '';
		}
		$out .= $default === '' ? '' : $this->areaFilters($default, $conf);
		foreach ($this->data['ospf6Areas'] ?? [] as $area) {
			$out .= $this->areaTypeLine($area['area'], $area['type'] ?? 'none');
			foreach ($area['row'] ?? [] as $range) {
				$out .= self::on($range, 'rangeprefix') ? ' area ' . $area['area'] . ' range ' . $range['rangeprefix']
					. (self::on($range, 'rangenotadvertise') ? ' not-advertise' : (self::on($range, 'rangecost') ? ' cost ' . $range['rangecost'] : '')) . "\n" : '';
			}
			$out .= $this->areaFilters($area['area'], $area);
		}
		return $out;
	}

	private function bfd(): string {
		if (($this->raw['bfdd'] ?? '') !== '') {
			return $this->raw['bfdd'];
		}
		if ($this->active('bfd') === null) {
			return '';
		}
		$out = "bfd\n";
		foreach ($this->data['bfdProfiles'] ?? [] as $profile) {
			$out .= ' profile ' . $profile['name'] . "\n";
			foreach (['detectmultiplier' => 'detect-multiplier', 'receiveinterval' => 'receive-interval', 'transmitinterval' => 'transmit-interval', 'echointerval' => 'echo-interval'] as $key => $keyword) {
				$out .= self::on($profile, $key) ? '  ' . $keyword . ' ' . $profile[$key] . "\n" : '';
			}
			$out .= (self::on($profile, 'passive') ? "  passive-mode\n" : '') . (self::on($profile, 'shutdown') ? "  shutdown\n" : "  no shutdown\n")
				. (self::on($profile, 'echomode') ? "  echo-mode\n" : '') . (self::on($profile, 'minimumttl') ? '  minimum-ttl ' . $profile['minimumttl'] . "\n" : '') . " !\n";
		}
		foreach ($this->data['bfdPeers'] ?? [] as $peer) {
			$line = ' peer ' . $peer['peer'] . (self::on($peer, 'multihop') ? ' multihop' : '');
			if (self::on($peer, 'local_address')) {
				$line .= ' local-address ' . $peer['local_address'];
			}
			if (self::set($peer, 'interface')) {
				if (!isset($this->devices[$peer['interface']])) {
					continue;
				}
				$line .= ' interface ' . $this->devices[$peer['interface']];
			}
			$out .= $line . "\n";
			if (!self::set($peer, 'profile')) {
				foreach (['detectmultiplier' => 'detect-multiplier', 'receiveinterval' => 'receive-interval', 'transmitinterval' => 'transmit-interval', 'echointerval' => 'echo-interval'] as $key => $keyword) {
					$out .= self::on($peer, $key) ? '  ' . $keyword . ' ' . $peer[$key] . "\n" : '';
				}
				$out .= (self::on($peer, 'shutdown') ? "  shutdown\n" : "  no shutdown\n") . (self::on($peer, 'echomode') ? "  echo-mode\n" : '');
			} else {
				$out .= '  profile ' . $peer['profile'] . "\n";
			}
			$out .= " !\n";
		}
		return $out;
	}

	// --------------------------------------------------------------------------------------------------------------- BGP

	private function bgp(): array {
		if (($this->raw['bgpd'] ?? '') !== '') {
			return [$this->raw['bgpd'], ''];
		}
		$conf = $this->active('bgp');
		if ($conf === null || !self::on($conf, 'asnum')) {
			return ['', ''];
		}
		$global = $this->record('global');
		$adv = $this->record('bgpAdvanced');
		$families = array_fill_keys(self::BGP_FAMILIES, ['pre' => '', 'body' => '']);
		$out = 'router bgp ' . $conf['asnum'] . "\n";
		$out .= self::on($conf, 'adjacencylog') ? " bgp log-neighbor-changes\n" : '';
		$out .= self::on($conf, 'nodefipv4unicast') ? " no bgp default ipv4-unicast\n" : '';
		$routerId = Rules::ipv4($conf['routerid'] ?? '') ? $conf['routerid'] : ($global['routerid'] ?? '');
		$out .= Rules::ipv4($routerId) ? ' bgp router-id ' . $routerId . "\n" : '';
		$out .= self::on($conf, 'grglobaldisable') ? " bgp graceful-restart-disable\n" : '';
		$out .= self::on($conf, 'disablepreservefwstate') ? " bgp graceful-restart preserve-fw-state\n" : '';
		foreach (['grstalepathtime' => 'stalepath-time', 'grrestarttimetime' => 'restart-time', 'grselectdefertime' => 'select-defer-time', 'grribstaletime' => 'rib-stale-time'] as $key => $keyword) {
			$out .= self::on($conf, $key) ? ' bgp graceful-restart ' . $keyword . ' ' . $conf[$key] . "\n" : '';
		}
		$out .= self::on($conf, 'gsenable') ? " bgp graceful-shutdown\n" : '';
		if (self::on($conf, 'shutdown')) {
			$out .= ' bgp shutdown' . (self::on($conf, 'shutdownmessage') ? ' message "' . $conf['shutdownmessage'] . '"' : '') . "\n";
		}
		$out .= self::on($conf, 'timers_keepalive') && self::on($conf, 'timers_holdtime') ? ' timers bgp ' . $conf['timers_keepalive'] . ' ' . $conf['timers_holdtime'] . "\n" : '';
		if (self::on($conf, 'timers_updatedelay')) {
			$out .= ' update-delay ' . $conf['timers_updatedelay'] . (self::on($conf, 'timers_peerwait') && (int)$conf['timers_peerwait'] <= (int)$conf['timers_updatedelay']
				? ' ' . $conf['timers_peerwait'] : '') . "\n";
		}
		$out .= $this->bgpAdvanced($adv);
		$networks = $conf['row'] ?? [];
		foreach (self::BGP_FAMILIES as $family) {
			$ipFamily = strtok($family, ' ');
			$net = static fn(string $prefix): bool => $ipFamily === 'ipv4' ? Rules::network($prefix, 4) : Rules::network($prefix, 6);
			foreach ($adv['row'] ?? [] as $aggregate) {
				if (self::on($aggregate, 'aggregateaddr') && $net($aggregate['aggregateaddr'])) {
					$families[$family]['pre'] .= '  aggregate-address ' . $aggregate['aggregateaddr'] . (self::on($aggregate, 'aggregateasset') ? ' as-set' : '')
						. (self::on($aggregate, 'aggregatesummaryonly') ? ' summary-only' : '') . "\n";
				}
			}
			if (self::on($adv, 'distanceadmin') && self::on($adv, 'distanceadminprefix') && $net($adv['distanceadminprefix'])) {
				$families[$family]['pre'] .= '  distance ' . $adv['distanceadmin'] . ' ' . $adv['distanceadminprefix'] . (self::set($adv, 'distanceadminacl') ? ' ' . $adv['distanceadminacl'] : '') . "\n";
			}
			if (self::on($adv, 'bgpdistanceext') && self::on($adv, 'bgpdistanceint') && self::on($adv, 'bgpdistancelocal')) {
				$families[$family]['pre'] .= '  distance bgp ' . $adv['bgpdistanceext'] . ' ' . $adv['bgpdistanceint'] . ' ' . $adv['bgpdistancelocal'] . "\n";
			}
			$families[$family]['pre'] .= self::set($adv, 'tablemap') ? '  table-map ' . $adv['tablemap'] . "\n" : '';
			foreach (['connected', 'static', 'kernel', 'ospf', 'ospf6', 'rip'] as $source) {
				if (($ipFamily === 'ipv4' && $source === 'ospf6') || ($ipFamily === 'ipv6' && in_array($source, ['ospf', 'rip'], true))) {
					continue;
				}
				$value = $conf['redistribute' . $source] ?? 'no';
				$families[$family]['pre'] .= in_array($value, [$ipFamily, 'yes'], true) ? '  redistribute ' . $source . "\n" : '';
			}
			foreach ($networks as $network) {
				$prefix = $network['distributeroutevalue'] ?? '';
				if ($prefix !== '' && $net($prefix)) {
					$families[$family]['pre'] .= '  network ' . $prefix . (self::set($network, 'distributeroutemap') ? '  route-map ' . $network['distributeroutemap'] : '') . "\n";
				}
			}
		}
		$out .= $this->bgpNeighbors($families);
		$sections = '';
		foreach ($families as $family => $parts) {
			if ($parts['pre'] !== '') {
				$sections .= ' address-family ' . $family . "\n" . $parts['pre'] . $parts['body'] . " exit-address-family\n !\n";
			}
		}
		return [$out . $sections, $this->rpki($conf)];
	}

	private function bgpAdvanced(array $adv): string {
		if ($adv === []) {
			return " no bgp network import-check\n";
		}
		$out = '';
		$simple = ['default_localpref' => 'bgp default local-preference %s', 'timers_coalesce' => 'coalesce-time %s', 'timers_routemapdelay' => 'bgp route-map delay-timer %s',
			'routereflectorclusterid' => 'bgp cluster-id %s', 'confedas' => 'bgp confederation identifier %s', 'confedpeers' => 'bgp confederation peers %s',
			'subgrouppktqueuemax' => 'bgp default subgroup-pkt-queue-max %s', 'writequanta' => 'write-quanta %s'];
		$flags = ['fastexternalfailover' => 'no bgp fast-external-failover', 'rejcectassetasconfedset' => 'bgp reject-as-sets',
			'routereflectorallowoutboundpolicy' => 'bgp route-reflector allow-outbound-policy', 'routereflectorclienttoclient' => 'no bgp client-to-client reflection',
			'meddeterministic' => 'bgp deterministic-med', 'medalwayscompare' => 'bgp always-compare-med', 'bgpbestpathasconfed' => 'bgp bestpath as-path confed',
			'bgpbestpathasignore' => 'bgp bestpath as-path ignore', 'bgpbestpathcomparerouterid' => 'bgp bestpath compare-routerid',
			'disableebgpconnectedroutecheck' => 'bgp disable-ebgp-connected-route-check', 'disableebgprequirepolicy' => 'no bgp ebgp-requires-policy'];
		foreach ($simple as $key => $format) {
			if (self::on($adv, $key)) {
				$out .= ' ' . sprintf($format, $adv[$key]) . "\n";
			}
		}
		if (self::on($adv, 'dampening_halflife')) {
			$out .= ' bgp dampening ' . $adv['dampening_halflife'];
			foreach (['dampening_reuse', 'dampening_suppress', 'dampening_suppressduration'] as $key) {
				if (!self::on($adv, $key)) {
					break;
				}
				$out .= ' ' . $adv[$key];
			}
			$out .= "\n";
		}
		foreach ($flags as $key => $line) {
			$out .= self::on($adv, $key) ? ' ' . $line . "\n" : '';
		}
		$out .= self::on($adv, 'networkimportcheck') ? " bgp network import-check\n" : " no bgp network import-check\n";
		if (self::on($adv, 'maxmedadmin')) {
			$out .= " bgp max-med administrative\n";
		} elseif (self::on($adv, 'maxmedadminvalue')) {
			$out .= ' bgp max-med administrative ' . $adv['maxmedadminvalue'] . "\n";
		}
		if (self::on($adv, 'maxmedstartup')) {
			$out .= ' bgp max-med on-startup ' . $adv['maxmedstartup'] . (self::on($adv, 'maxmedstartupvalue') ? ' ' . $adv['maxmedstartupvalue'] : '') . "\n";
		}
		$out .= self::on($adv, 'bgpbestpathasmulti') ? ' bgp bestpath as-path multipath-relax' . (self::on($adv, 'bgpbestpathasmultigenasset') ? ' as-set' : '') . "\n" : '';
		if (self::on($adv, 'bgpbestpathmedconfed') || self::on($adv, 'bgpbestpathmedmissing')) {
			$out .= ' bgp bestpath med' . (self::on($adv, 'bgpbestpathmedconfed') ? ' confed' : '') . (self::on($adv, 'bgpbestpathmedmissing') ? ' missing-as-worst' : '') . "\n";
		}
		$out .= !array_key_exists('enforcefirstas', $adv) || self::on($adv, 'enforcefirstas') ? " bgp enforce-first-as\n" : " no bgp enforce-first-as\n";
		return $out;
	}

	private function bgpNeighbors(array &$families): string {
		$out = '';
		foreach ($this->data['bgpNeighbors'] ?? [] as $n) {
			$peer = $n['peer'];
			$isAddress = Rules::ip($peer);
			$active = [];
			if (!$isAddress) {
				$out .= ' neighbor ' . $peer . " peer-group\n";
				$active = self::BGP_FAMILIES;
			} else {
				if (self::set($n, 'peergroup')) {
					$out .= ' neighbor ' . $peer . ' peer-group ' . $n['peergroup'] . "\n";
				}
				$v4 = Rules::ipv4($peer);
				foreach (self::BGP_FAMILIES as $family) {
					if (($family === 'ipv4 unicast' && ($v4 || self::on($n, 'bothaf'))) || ($family === 'ipv6 unicast' && (!$v4 || self::on($n, 'bothaf')))) {
						$families[$family]['pre'] .= '  neighbor ' . $peer . " activate\n";
						$active[] = $family;
					}
				}
			}
			$out .= self::on($n, 'asnum') ? ' neighbor ' . $peer . ' remote-as ' . $n['asnum'] . "\n" : '';
			$out .= self::on($n, 'descr') ? ' neighbor ' . $peer . ' description ' . substr($n['descr'], 0, 80) . "\n" : '';
			if (self::on($n, 'shutdown')) {
				$out .= ' neighbor ' . $peer . ' shutdown' . (self::on($n, 'shutdownmessage') ? ' message "' . $n['shutdownmessage'] . '"' : '') . "\n";
			}
			if (self::on($n, 'shutdownautortt')) {
				$out .= ' neighbor ' . $peer . ' shutdown rtt ' . $n['shutdownautortt'] . ' count ' . (self::on($n, 'shutdownautokeepalive') ? $n['shutdownautokeepalive'] : '1') . "\n";
			}
			$out .= match ($n['grmode'] ?? 'default') {
				'restart' => '  neighbor ' . $peer . " graceful-restart\n", 'helper' => '  neighbor ' . $peer . " graceful-restart-helper\n",
				'disable' => '  neighbor ' . $peer . " graceful-restart-disable\n", default => '',
			};
			if (self::set($n, 'updatesource') && isset($this->addresses[$n['updatesource']]) && ($n['updatesource_type'] ?? 'ipv4') === 'ipv4') {
				$out .= ' neighbor ' . $peer . ' update-source ' . $this->addresses[$n['updatesource']][0] . "\n";
			}
			[$base] = explode('-', $n['password_type'] ?? 'none', 2);
			$out .= self::on($n, 'password') && in_array($base, ['frr', 'both'], true) ? ' neighbor ' . $peer . ' password ' . $n['password'] . "\n" : '';
			if (self::on($n, 'timers_keepalive')) {
				$out .= ' neighbor ' . $peer . ' timers ' . $n['timers_keepalive'] . (self::on($n, 'timers_holdtime') ? ' ' . $n['timers_holdtime'] : '') . "\n";
			}
			$out .= self::on($n, 'timers_connect') ? ' neighbor ' . $peer . ' timers connect ' . $n['timers_connect'] . "\n" : '';
			$out .= self::on($n, 'passive') ? ' neighbor ' . $peer . " passive\n" : '';
			$out .= self::on($n, 'advertisementinterval') ? ' neighbor ' . $peer . ' advertisement-interval ' . $n['advertisementinterval'] . "\n" : '';
			if (self::on($n, 'bfdenable')) {
				$bfd = self::set($n, 'bfd_peer') && $n['bfd_peer'] !== 'default' ? $n['bfd_peer'] : $peer;
				$out .= ' neighbor ' . $bfd . " bfd\n" . (self::on($n, 'bfd_check_control_plane_failure') ? ' neighbor ' . $bfd . " bfd check-control-plane-failure\n" : '');
			}
			foreach (['capability' => 'capability dynamic', 'capability_nexthop' => 'capability extended-nexthop', 'dontcapabilitynegotiate' => 'dont-capability-negotiate',
				'overridecapability' => 'override-capability', 'disableconnectedcheck' => 'disable-connected-check', 'enforcemultihop' => 'enforce-multihop', 'solo' => 'solo'] as $key => $keyword) {
				$out .= self::on($n, $key) ? ' neighbor ' . $peer . ' ' . $keyword . "\n" : '';
			}
			$out .= in_array($n['capability_orf'] ?? '', ['send', 'receive', 'both'], true) ? ' neighbor ' . $peer . ' capability orf prefix-list ' . $n['capability_orf'] . "\n" : '';
			$out .= self::on($n, 'ttlsecurityhops') ? ' neighbor ' . $peer . ' ttl-security hops ' . $n['ttlsecurityhops'] . "\n" : '';
			if (($n['ebgpmultihop'] ?? '') === '0') {
				$out .= ' neighbor ' . $peer . " ebgp-multihop\n";
			} elseif (self::on($n, 'ebgpmultihop')) {
				$out .= ' neighbor ' . $peer . ' ebgp-multihop ' . $n['ebgpmultihop'] . "\n";
			}
			if (self::on($n, 'localas_num')) {
				$out .= ' neighbor ' . $peer . ' local-as ' . $n['localas_num'] . (self::on($n, 'localas_noprepend') ? ' no-prepend' . (self::on($n, 'localas_replaceas') ? ' replace-as' : '') : '') . "\n";
			}
			foreach ($active as $family) {
				$out2 = '';
				$p = '  neighbor ' . $peer . ' ';
				$originate = $n['defaultoriginate'] ?? 'no';
				if ($originate !== 'no' && ($originate === 'yes' || str_contains($family, $originate))) {
					$out2 .= $p . 'default-originate' . (self::set($n, 'defaultoriginateroutemap') ? ' route-map ' . $n['defaultoriginateroutemap'] : '') . "\n";
				}
				$out2 .= match ($n['sendcommunity'] ?? 'disabled') {
					'disabled' => '  no neighbor ' . $peer . " send-community\n", 'enabled' => $p . "send-community\n",
					'standard', 'extended', 'both' => $p . 'send-community ' . $n['sendcommunity'] . "\n", default => '',
				};
				if (self::on($n, 'maximumprefix_num')) {
					$out2 .= $p . 'maximum-prefix ' . $n['maximumprefix_num'] . (self::on($n, 'maximumprefix_threshold') ? ' ' . $n['maximumprefix_threshold'] : '')
						. (self::on($n, 'maximumprefix_warnonly') ? ' warning-only' : (self::on($n, 'maximumprefix_restart') ? ' restart ' . $n['maximumprefix_restart'] : '')) . "\n";
				}
				$out2 .= self::on($n, 'maximumprefixout_num') ? $p . 'maximum-prefix-out ' . $n['maximumprefixout_num'] . "\n" : '';
				$out2 .= match ($n['nexthopself'] ?? 'disabled') { 'enabled' => $p . "next-hop-self\n", 'force' => $p . "next-hop-self force\n", default => '' };
				$out2 .= self::on($n, 'softreconfigurationinbound') ? $p . "soft-reconfiguration inbound\n" : '';
				foreach (['distribute_in' => 'distribute-list %s in', 'distribute_out' => 'distribute-list %s out', 'prefixfilter_in' => 'prefix-list %s in',
					'prefixfilter_out' => 'prefix-list %s out', 'aspathfilter_in' => 'filter-list %s in', 'aspathfilter_out' => 'filter-list %s out',
					'routemap_in' => 'route-map %s in', 'routemap_out' => 'route-map %s out', 'unsuppressmap' => 'unsuppress-map %s'] as $key => $format) {
					$out2 .= self::set($n, $key) ? $p . sprintf($format, $n[$key]) . "\n" : '';
				}
				$out2 .= self::on($n, 'weight') ? $p . 'weight ' . $n['weight'] . "\n" : '';
				$out2 .= self::on($n, 'addpathtxallpaths') ? $p . "addpath-tx-all-paths\n" : '';
				$out2 .= self::on($n, 'addpathtxbestpathperas') ? $p . "addpath-tx-bestpath-per-AS\n" : '';
				if (self::set($n, 'allowasin') && $n['allowasin'] !== 'disabled') {
					$out2 .= $p . 'allowas-in ' . ($n['allowasin'] === 'origin' ? 'origin' : $n['allowasin']) . "\n";
				}
				$out2 .= self::on($n, 'asoverride') ? $p . "as-override\n" : '';
				if (self::on($n, 'attributeunchanged')) {
					$out2 .= $p . 'attribute-unchanged' . (self::on($n, 'attributeunchanged_aspath') ? ' as-path' : '') . (self::on($n, 'attributeunchanged_med') ? ' med' : '')
						. (self::on($n, 'attributeunchanged_nexthop') ? ' next-hop' : '') . "\n";
				}
				if (self::on($n, 'removeprivateas')) {
					$out2 .= $p . 'remove-private-AS' . (self::on($n, 'removeprivateas_all') ? ' all' : '') . (self::on($n, 'removeprivateas_replace') ? ' replace-AS' : '') . "\n";
				}
				$out2 .= self::on($n, 'routeclient_reflector') ? $p . "route-reflector-client\n" : '';
				$out2 .= self::on($n, 'routeclient_server') ? $p . "route-server-client\n" : '';
				$families[$family]['body'] .= $out2;
			}
		}
		return $out === '' ? '' : $out . " !\n";
	}

	private function rpki(array $conf): string {
		$servers = $this->data['bgpRpki'] ?? [];
		if (!self::on($conf, 'enablerpki') || $servers === []) {
			return '';
		}
		$out = "rpki\n";
		foreach (['rpkipollingperiod' => 'polling_period', 'rpkiexpireinterval' => 'expire_interval', 'rpkiretryinterval' => 'retry_interval'] as $key => $keyword) {
			$out .= self::on($conf, $key) ? ' rpki ' . $keyword . ' ' . $conf[$key] . "\n" : '';
		}
		foreach ($servers as $server) {
			$out .= ' rpki cache ' . $server['cacheserver'] . ' ' . ($server['port'] ?? '323');
			foreach (['username', 'privkeypath', 'pubkeypath'] as $key) {
				$out .= self::on($server, $key) ? ' ' . $server[$key] : '';
			}
			$out .= ' preference ' . ($server['preference'] ?? '1') . "\n";
		}
		return $out;
	}

	// ---------------------------------------------------------------------------------------------------------- the file

	/** @return string|null the whole `frr.conf`, or null when FRR is switched off */
	public function render(): ?string {
		$global = $this->record('global');
		if (!self::on($global, 'enable')) {
			return null;
		}
		$saved = $this->record('raw')['frr'] ?? '';
		if ($saved !== '') {
			return $saved;
		}
		$this->interfaces = $this->descriptions = [];
		$this->zebraExtra = '';
		$sections = ['staticd' => $this->staticRoutes()];
		$rip = $this->rip();
		$ospf = $this->ospf();
		$ospf6 = $this->ospf6();
		$bfd = $this->bfd();
		[$bgp, $rpki] = $this->bgp();
		$interfaces = '';
		foreach ($this->interfaces as $device => $lines) {
			$description = [];
			foreach (['ospfd', 'ospf6d', 'ripd'] as $daemon) {
				if (isset($this->descriptions[$device][$daemon])) {
					$description[] = $daemon . ': ' . $this->descriptions[$device][$daemon];
				}
			}
			$interfaces .= 'interface ' . $device . "\n" . ($description === [] ? '' : ' description "' . str_replace('"', "'", implode(' - ', $description)) . "\"\n") . $lines;
		}
		$sections += ['interfaces' => $interfaces, 'bgpd' => $bgp, 'rpki' => $rpki, 'ospfd' => $ospf, 'ospf6d' => $ospf6, 'ripd' => $rip, 'zebra' => $this->zebra(), 'bfdd' => $bfd];
		$conf = "! Generated by FreeSense. Changes made here are replaced when the settings are saved.\nfrr defaults traditional\nhostname " . $this->hostname . "\n";
		$conf .= self::on($global, 'password') ? 'password ' . $global['password'] . "\n" : '';
		$conf .= self::on($global, 'logging') ? "log syslog\n" : '';
		$conf .= self::on($global, 'enablesnmpagentx') ? "agentx\n" : '';
		$nht = $global['nht'] ?? 'none';
		$conf .= in_array($nht, ['ipv4', 'both'], true) ? "ip nht resolve-via-default\n" : '';
		$conf .= in_array($nht, ['ipv6', 'both'], true) ? "ipv6 nht resolve-via-default\n" : '';
		$conf .= "service integrated-vtysh-config\n" . (self::on($global, 'passwordencrypt') ? "service password-encryption\n" : '') . "!\n";
		if (self::on($global, 'routerid')) {
			$conf .= (Rules::ipv4($global['routerid']) ? 'ip' : 'ipv6') . ' router-id ' . $global['routerid'] . "\n!\n";
		}
		foreach ($sections as $text) {
			$conf .= $text === '' ? '' : $text . "!\n";
		}
		return $conf . "line vty\n!\n";
	}

	/** The TCP MD5 security associations for `setkey`: [add file, delete file]. */
	public function tcpMd5(): array {
		$pairs = [];
		foreach ($this->record('raw')['row'] ?? [] as $row) {
			if (self::on($row, 'tcpsigsrc') && self::on($row, 'tcpsigdst') && self::on($row, 'tcpsigpw')) {
				$pairs[] = [$row['tcpsigsrc'], $row['tcpsigdst'], $row['tcpsigpw'], self::on($row, 'tcpsigbidir')];
			}
		}
		$add = $delete = '';
		foreach ($pairs as [$source, $destination, $password, $both]) {
			foreach ($both ? [[$source, $destination], [$destination, $source]] : [[$source, $destination]] as [$from, $to]) {
				$add .= 'add ' . $from . ' ' . $to . ' tcp 0x1000 -A tcp-md5 "' . $password . "\";\n";
				$delete .= 'delete ' . $from . ' ' . $to . " tcp 0x1000;\n";
			}
		}
		foreach ($this->data['bgpNeighbors'] ?? [] as $n) {
			[$base, $bidirectional] = array_pad(explode('-', $n['password_type'] ?? 'none', 2), 2, '');
			$local = $this->addresses[$n['updatesource'] ?? ''][0] ?? null;
			if ($local === null || !self::on($n, 'password') || !Rules::ip($n['peer']) || !in_array($base, ['setkey', 'both'], true)) {
				continue;
			}
			$add .= 'add ' . $local . ' ' . $n['peer'] . ' tcp 0x1000 -A tcp-md5 "' . $n['password'] . "\";\n";
			$delete .= 'delete ' . $local . ' ' . $n['peer'] . " tcp 0x1000;\n";
			if ($bidirectional === 'bidir') {
				$add .= 'add ' . $n['peer'] . ' ' . $local . ' tcp 0x1000 -A tcp-md5 "' . $n['password'] . "\";\n";
				$delete .= 'delete ' . $n['peer'] . ' ' . $local . " tcp 0x1000;\n";
			}
		}
		return [$add, $delete];
	}
}
