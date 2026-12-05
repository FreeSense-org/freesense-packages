<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use DomainException;

final class NtopngConfiguration {
	public const string DATA_DIR = '/var/db/ntopng';
	public const string SHARE_DIR = '/usr/local/share/ntopng';
	public const string CERT_FILE = self::SHARE_DIR.'/httpdocs/ssl/ntopng-cert.pem';
	public const string GEOIP_DIR = self::SHARE_DIR.'/httpdocs/geoip';
	public const array REDIS_ARGUMENTS = ['--daemonize','no','--bind','127.0.0.1','::1','--port','6379','--protected-mode','yes',
		'--dbfilename','ntopng.rdb','--dir',self::DATA_DIR];
	public const array GEOIP_DATABASES = ['GeoLite2-City','GeoLite2-ASN'];

	/** The web server address: an interface address, or every address of the family for All (v4 first, as on the pinned release). */
	public static function listen(NtopngPolicy $policy): string {
		$s = $policy->settings;
		$v6 = !$s['serverIpv4'];
		$address = $policy->listeners[0]['address'] ?? ($v6 ? '::' : '0.0.0.0');
		return ($v6 ? '['.$address.']' : $address).':'.NtopngPolicy::PORT;
	}

	public static function render(NtopngPolicy $policy): string {
		$s = $policy->settings;
		if (!$s['enabled']) throw new DomainException('Enable and review ntopng before starting.');
		$lines = ['--data-dir='.self::DATA_DIR,'--user=ntopng','--http-port=0','--https-port='.self::listen($policy)];
		if (!$s['promiscuous']) $lines[] = '--no-promisc';
		foreach ($policy->devices as $device) $lines[] = '--interface='.$device;
		$lines[] = '--dns-mode='.$s['dnsMode'];
		if ($s['networks'] !== []) {
			$lines[] = '--local-networks='.implode(',',array_map(static fn(array $n): string => $n['cidr'].($n['name'] !== '' ? '='.$n['name'] : ''),$s['networks']));
		}
		array_push($lines,...NtopngPolicy::customLines($s['customConfig']));
		return implode("\n",$lines)."\n";
	}
}
