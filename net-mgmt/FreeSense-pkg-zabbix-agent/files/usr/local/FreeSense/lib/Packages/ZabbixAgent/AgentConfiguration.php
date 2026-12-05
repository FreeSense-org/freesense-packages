<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DomainException;

final class AgentConfiguration {
	public const string NATIVE_PID_DIR = '/var/run/freesense-zabbix-pid';
	public const array ITEMS = ['agent.ping','agent.hostname','agent.version','system.uptime','system.cpu.num',
		'system.cpu.load[all,avg1]','vm.memory.size[total]','vm.memory.size[available]'];

	public const string MATERIAL_DIR = '/var/run/freesense-zabbix-tls';
	public const string SYSTEM_CA = '/usr/local/share/certs/ca-root-nss.crt';
	/** Private files of one generation, written for the unprivileged agent: authority, revocation list, certificate, key, pre-shared key. */
	public const array MATERIAL = ['ca','crl','cert','key','psk'];

	public static function materialPath(string $slot, string $name): string { return self::MATERIAL_DIR.'/'.$slot.'-'.$name.'.pem'; }

	/** The names of the private files this policy needs. @return list<string> */
	public static function materialNames(AgentPolicy $policy): array {
		$s = $policy->settings;
		$names = [];
		if (($s['tlsCa'] !== '' && !$s['tlsCaSystem'])) $names[] = 'ca';
		if ($s['tlsCrl'] !== '') $names[] = 'crl';
		if ($s['tlsCert'] !== '') array_push($names,'cert','key');
		if ($policy->usesPsk()) $names[] = 'psk';
		return $names;
	}

	public static function render(AgentPolicy $policy, string $slot = 'a'): string {
		$settings = $policy->settings;
		if (!$settings['enabled']) throw new DomainException('Enable and review the passive agent before starting.');
		$accept = $settings['tlsAccept'];
		$lines = [
			'Server='.implode(',',$settings['servers']), 'Hostname='.$settings['hostname'],
			'ListenIP='.implode(',',array_column($policy->listeners,'address')), 'ListenPort='.$settings['listenPort'],
			'Timeout='.$settings['timeout'], 'StartAgents='.$settings['startAgents'],
			'AllowRoot=0', 'User=zabbix', 'PidFile='.self::NATIVE_PID_DIR.'/agent.pid',
			'LogType=system', 'DebugLevel=3', 'UnsafeUserParameters=0',
			'RefreshActiveChecks='.$settings['refreshActiveChecks'], 'BufferSend='.$settings['bufferSend'], 'BufferSize='.$settings['bufferSize'],
			'TLSConnect='.$settings['tlsConnect'], 'TLSAccept='.implode(',',$accept),
		];
		if ($settings['serverActive']) {
			$lines[] = 'ServerActive='.implode(',',array_map(static fn(array $row): string =>
				(str_contains($row['host'],':') ? '['.$row['host'].']' : $row['host']).':'.$row['port'],$settings['serverActive']));
		}
		if ($settings['tlsCaSystem']) $lines[] = 'TLSCAFile='.self::SYSTEM_CA;
		elseif ($settings['tlsCa'] !== '') $lines[] = 'TLSCAFile='.self::materialPath($slot,'ca');
		if ($settings['tlsCrl'] !== '') $lines[] = 'TLSCRLFile='.self::materialPath($slot,'crl');
		if ($settings['tlsCert'] !== '') array_push($lines,'TLSCertFile='.self::materialPath($slot,'cert'),'TLSKeyFile='.self::materialPath($slot,'key'));
		if ($settings['tlsPskIdentity'] !== '' && $policy->usesPsk()) $lines[] = 'TLSPSKIdentity='.$settings['tlsPskIdentity'];
		if ($policy->usesPsk()) $lines[] = 'TLSPSKFile='.self::materialPath($slot,'psk');
		// User parameters are shell commands: they are emitted only while a holder confirmed exactly this content (Raw, RawGate).
		$user = $policy->rawTrusted ? $settings['userParameters'] : [];
		foreach (self::ITEMS as $item) $lines[] = 'AllowKey='.$item;
		foreach ($user as $row) $lines[] = 'AllowKey='.$row['key'];
		$lines[] = 'DenyKey=*';
		foreach ($user as $row) $lines[] = 'UserParameter='.$row['key'].','.$row['command'];
		return implode("\n",$lines)."\n";
	}
}
