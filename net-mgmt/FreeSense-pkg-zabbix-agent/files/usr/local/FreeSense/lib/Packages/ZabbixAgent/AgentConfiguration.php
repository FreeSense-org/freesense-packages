<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DomainException;

final class AgentConfiguration {
	public const string NATIVE_PID_DIR = '/var/run/freesense-zabbix-pid';
	public const array ITEMS = ['agent.ping','agent.hostname','agent.version','system.uptime','system.cpu.num',
		'system.cpu.load[all,avg1]','vm.memory.size[total]','vm.memory.size[available]'];

	public static function render(AgentPolicy $policy): string {
		$settings = $policy->settings;
		if (!$settings['enabled']) throw new DomainException('Enable and review the passive agent before starting.');
		$lines = [
			'Server='.implode(',',$settings['servers']), 'Hostname='.$settings['hostname'],
			'ListenIP='.implode(',',array_column($policy->listeners,'address')), 'ListenPort='.$settings['listenPort'],
			'Timeout='.$settings['timeout'], 'StartAgents='.$settings['startAgents'],
			'AllowRoot=0', 'User=zabbix', 'PidFile='.self::NATIVE_PID_DIR.'/agent.pid',
			'LogType=system', 'DebugLevel=3', 'TLSAccept=unencrypted', 'UnsafeUserParameters=0',
		];
		foreach (self::ITEMS as $item) $lines[] = 'AllowKey='.$item;
		$lines[] = 'DenyKey=*';
		return implode("\n",$lines)."\n";
	}
}
