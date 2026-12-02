<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use FreeSense\Fleet\{NodeCallback,NodeTimeTemplate};
use FreeSense\System\GeneralSettings;
use FreeSense\Validation\InvalidField;

enum TemplateDomain: string {
	case Dns = 'dns';
	case Time = 'time';

	public function label(): string { return $this === self::Dns ? 'DNS' : 'Time'; }
	public function path(): string { return $this === self::Dns ? NodeCallback::DNS_PATH : NodeCallback::TIME_PATH; }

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
		if (!is_bool($source['dnsallowoverride'] ?? null) || !is_array($source['dnsservers'] ?? null)) throw new InvalidField('dnsservers','Invalid DNS settings.');
		return ['dnsservers'=>self::addresses($source['dnsservers'],$observed),'dnsallowoverride'=>$source['dnsallowoverride']];
	}
}
