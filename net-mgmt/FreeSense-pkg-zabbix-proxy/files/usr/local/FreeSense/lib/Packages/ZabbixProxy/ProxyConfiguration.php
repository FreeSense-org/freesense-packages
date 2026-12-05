<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

use DomainException;

final class ProxyConfiguration {
	public const string RUN_DIRECTORY = '/var/run/freesense-zabbix-proxy-pid';
	public const string MATERIAL_DIR = '/var/run/freesense-zabbix-proxy-tls';
	public const string SYSTEM_CA = '/usr/local/share/certs/ca-root-nss.crt';
	/** The proxy's own SQLite buffer lives in a directory owned by the unprivileged account. */
	public const string DATABASE = ProxyPolicy::TRAPPER_DIRECTORY.'/proxy.db';
	/** Private files of one generation, written for the unprivileged proxy: authority, revocation list, certificate, key, pre-shared key. */
	public const array MATERIAL = ['ca','crl','cert','key','psk'];

	public static function materialPath(string $slot, string $name): string { return self::MATERIAL_DIR.'/'.$slot.'-'.$name.'.pem'; }

	/** The names of the private files this policy needs. @return list<string> */
	public static function materialNames(ProxyPolicy $policy): array {
		$s = $policy->settings;
		$names = [];
		if ($s['tlsCa'] !== '' && !$s['tlsCaSystem']) $names[] = 'ca';
		if ($s['tlsCrl'] !== '') $names[] = 'crl';
		if ($s['tlsCert'] !== '') array_push($names,'cert','key');
		if ($policy->usesPsk()) $names[] = 'psk';
		return $names;
	}

	/** An active proxy dials the servers; a passive proxy only lets them in. */
	public static function serverList(array $settings): string {
		if ($settings['proxyMode'] === 'passive') return implode(',',$settings['servers']);
		return implode(',',array_map(static fn(string $host): string =>
			(str_contains($host,':') ? '['.$host.']' : $host).':'.$settings['serverPort'],$settings['servers']));
	}

	public static function render(ProxyPolicy $policy, string $slot = 'a'): string {
		$s = $policy->settings;
		if (!$s['enabled']) throw new DomainException('Enable and review the proxy before starting.');
		$lines = [
			'ProxyMode='.($s['proxyMode'] === 'passive' ? 1 : 0), 'Server='.self::serverList($s), 'Hostname='.$s['hostname'],
			'ListenIP='.($policy->listeners === [] ? '127.0.0.1' : implode(',',array_column($policy->listeners,'address'))),
			'ListenPort='.$s['listenPort'], 'ConfigFrequency='.$s['configFrequency'], 'TrapperTimeout='.$s['trapperTimeout'],
			'StartTrappers='.$s['startTrappers'], 'AllowRoot=0', 'User=zabbix', 'PidFile='.self::RUN_DIRECTORY.'/proxy.pid',
			'LogType=system', 'DebugLevel=3', 'DBName='.self::DATABASE,
			'FpingLocation=/usr/local/sbin/fping', 'Fping6Location=/usr/local/sbin/fping6',
			'TLSConnect='.$s['tlsConnect'], 'TLSAccept='.implode(',',$s['tlsAccept']),
		];
		if ($s['tlsCaSystem']) $lines[] = 'TLSCAFile='.self::SYSTEM_CA;
		elseif ($s['tlsCa'] !== '') $lines[] = 'TLSCAFile='.self::materialPath($slot,'ca');
		if ($s['tlsCrl'] !== '') $lines[] = 'TLSCRLFile='.self::materialPath($slot,'crl');
		if ($s['tlsCert'] !== '') array_push($lines,'TLSCertFile='.self::materialPath($slot,'cert'),'TLSKeyFile='.self::materialPath($slot,'key'));
		if ($s['tlsPskIdentity'] !== '' && $policy->usesPsk()) $lines[] = 'TLSPSKIdentity='.$s['tlsPskIdentity'];
		if ($policy->usesPsk()) $lines[] = 'TLSPSKFile='.self::materialPath($slot,'psk');
		array_push($lines,'StartSNMPTrapper='.($s['startSnmpTrapper'] ? 1 : 0),'SNMPTrapperFile='.$s['snmpTrapperFile']);
		// Operator parameters follow the generated ones, as on the pinned release; the package-owned names were refused at save.
		// Raw parameters are emitted only while a holder confirmed exactly this content (Raw, RawGate).
		if ($policy->rawTrusted) array_push($lines,...ProxyPolicy::advancedLines($s['advancedParams']));
		return implode("\n",$lines)."\n";
	}
}
