<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\{NodeCallback,NodeSnmpTemplate,NodeSyslogTemplate,NodeTimeTemplate};
use FreeSense\System\GeneralSettings;
use FreeSense\Validation\InvalidField;

enum TemplateDomain: string {
	case Dns = 'dns';
	case Time = 'time';
	case Snmp = 'snmp';
	case Syslog = 'syslog';

	public function label(): string {
		return match ($this) { self::Dns => 'DNS', self::Time => 'Time', self::Snmp => 'SNMP', self::Syslog => 'Remote logging' };
	}

	public function path(): string {
		return match ($this) { self::Dns => NodeCallback::DNS_PATH, self::Time => NodeCallback::TIME_PATH, self::Snmp => NodeCallback::SNMP_PATH, self::Syslog => NodeCallback::SYSLOG_PATH };
	}

	/** Fields the controller keeps for the firewall but never shows again or compares by value. */
	public function secret(): ?string { return $this === self::Snmp ? 'rocommunity' : null; }

	/** The template reduced to what a firewall can report, so the two can be compared. */
	public function comparable(array $fields): array {
		if ($this !== self::Snmp) return $fields;
		$community = $fields['rocommunity'] ?? null;
		unset($fields['rocommunity']);
		return $fields + ['communityproof' => $community === null ? ($fields['communityproof'] ?? '') : NodeSnmpTemplate::proof($community)];
	}

	private static function addresses(array $addresses, bool $allowEmpty = false): array {
		if (!array_is_list($addresses) || (!$allowEmpty && !$addresses) || count($addresses) > GeneralSettings::MAX_DNS_SERVERS) {
			throw new InvalidField('dnsservers', 'Choose up to eight DNS servers in lookup order.');
		}
		$unique = [];
		foreach ($addresses as $address) {
			if (!is_string($address) || !filter_var($address, FILTER_VALIDATE_IP)) throw new InvalidField('dnsservers', 'Enter IPv4 or IPv6 server addresses.');
			$canonical = inet_ntop(inet_pton($address));
			if (isset($unique[$canonical])) throw new InvalidField('dnsservers', 'Choose each DNS server once.');
			$unique[$canonical] = true;
		}
		return array_keys($unique);
	}

	public function fields(array $source,bool $observed = false): array {
		if ($this === self::Time) {
			if ($observed && ($source['conflict'] ?? false) && array_key_exists('timezone',$source)
				&& $source['timezone'] === null && ($source['timeservers'] ?? null) === []) return ['timezone'=>null,'timeservers'=>[]];
			return NodeTimeTemplate::desired($source['timezone'] ?? null,$source['timeservers'] ?? null);
		}
		if ($this === self::Snmp) {
			if ($observed) {
				$proof = $source['communityproof'] ?? null;
				if (!is_string($proof) || ($proof !== '' && !preg_match('/\A[a-f0-9]{64}\z/', $proof))) throw new InvalidField('rocommunity', 'Invalid SNMP state.');
				return ['enable' => (bool)($source['enable'] ?? false), 'syslocation' => (string)($source['syslocation'] ?? ''), 'syscontact' => (string)($source['syscontact'] ?? ''), 'communityproof' => $proof];
			}
			return NodeSnmpTemplate::desired($source['enable'] ?? null, $source['syslocation'] ?? null, $source['syscontact'] ?? null, $source['rocommunity'] ?? null);
		}
		if ($this === self::Syslog) {
			if ($observed && ($source['conflict'] ?? false) && ($source['contents'] ?? null) === []) {
				return ['enable' => (bool)($source['enable'] ?? false), 'servers' => [], 'ipproto' => 'ipv4', 'contents' => []];
			}
			return NodeSyslogTemplate::desired($source['enable'] ?? null, $source['servers'] ?? null, $source['ipproto'] ?? null, $source['contents'] ?? null);
		}
		if (!is_bool($source['dnsallowoverride'] ?? null) || !is_array($source['dnsservers'] ?? null)) throw new InvalidField('dnsservers','Invalid DNS settings.');
		return ['dnsservers'=>self::addresses($source['dnsservers'],$observed),'dnsallowoverride'=>$source['dnsallowoverride']];
	}
}
