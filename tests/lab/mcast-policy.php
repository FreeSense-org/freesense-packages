<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Packages\MulticastBridge\Settings;

require '/usr/local/FreeSense/autoload.php';
if (PHP_OS !== 'FreeBSD' || !preg_match('/\Afsdiscr_[a-zA-Z0-9]{8}\z/', gethostname())) {
	exit(64);
}
$store = new ConfigurationStore('/cf/conf/freesense');
if ($argc === 5 && $argv[1] === 'setup') {
	$xml = '<freesense format="2.0"><interfaces>';
	foreach (['lan' => [$argv[2], '192.0.2.1'], 'opt1' => [$argv[3], '198.51.100.1'], 'opt2' => [$argv[4], '203.0.113.1']] as $role => [$device, $address]) {
		if (!InterfaceBinding::validDevice($device)) {
			throw new RuntimeException('Invalid lab device.');
		}
		$xml .= "<$role><enable/><if>$device</if><ipaddr>$address</ipaddr><subnet>24</subnet></$role>";
	}
	$store->save($xml . '</interfaces></freesense>');
	exit(0);
}
$page = new Settings($store);
$save = static function (string $operation, array $fields) use ($store, $page): void {
	$fields['revision'] = $page->values()['revision'];
	$store->editDocument(fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));
};
if ($argc === 2 && $argv[1] === 'channels') {
	$save('settings', ['enabled' => true, 'igmp' => 'quick', 'mld' => 'quick']);
	foreach ([17500 => 'static', 17501 => 'dynamic'] as $port => $kind) {
		$fixed = $kind === 'static';
		$save('channel', ['id' => 0, 'enabled' => true, 'description' => $kind, 'port' => $port,
			'ipv4' => '239.192.76.' . ($fixed ? '1' : '2'), 'ipv6' => 'ff15::' . ($fixed ? '7601' : '7602'),
			'inbound' => $fixed ? [] : ['lan'], 'outbound' => $fixed ? [] : ['opt1'],
			'static_inbound' => $fixed ? ['lan'] : [], 'static_outbound' => $fixed ? ['opt1'] : []]);
	}
	exit(0);
}
exit(64);
