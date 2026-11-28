<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\MulticastBridge\Settings;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$prefix = dirname(__DIR__) . '/net/FreeSense-pkg-mcast-bridge/files/usr/local';
foreach (['BridgeChannel', 'BridgePolicy', 'ChannelCatalog', 'Settings'] as $name) {
	require "$prefix/FreeSense/lib/Packages/MulticastBridge/$name.php";
}
function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
$dir = sys_get_temp_dir() . '/multicast-settings-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan><opt1><enable/><if>em1</if></opt1>'
		. '<wan><enable/><if>em2</if></wan></interfaces><installedpackages><other>keep</other></installedpackages></freesense>');
	$provider = new Settings($store);
	$write = static fn (string $op, array $fields): array => $store->editDocument(
		static fn (DOMDocument $doc): array => $provider->execute($op, $fields, $doc)
	);
	$initial = $provider->values();
	check(!$initial['enabled'] && $initial['channels'] === [] && $initial['availableRoles'] === ['lan', 'opt1'], 'Wrong default draft.');
	$settings = $write('settings', ['revision' => $initial['revision'], 'enabled' => true, 'igmp' => 'delay', 'mld' => 'never']);
	$channel = ['id' => 0, 'port' => 44000, 'enabled' => true, 'description' => 'Lab & guest <media>',
		'ipv6' => 'ff15::123', 'inbound' => ['lan'], 'static_outbound' => ['opt1'], 'outbound' => [], 'static_inbound' => []];
	$withChannel = $write('channel', ['revision' => $settings['revision']] + $channel);
	check($provider->values() === $withChannel && $withChannel['channels'][0]['bindings'] === ['LAN (em0)', 'OPT1 (em1)'],
		'The committed snapshot must reproduce the approved device list.');
	check($store->document()->getElementsByTagName('other')->item(0)->textContent === 'keep', 'Configuration sibling was overwritten.');
	$before = $store->read();
	try {
		$write('remove', ['revision' => $settings['revision'], 'id' => 44000]);
		throw new RuntimeException('Accepted an obsolete settings revision.');
	} catch (DomainException) {}
	check($store->read() === $before, 'A stale mutation wrote configuration.');
	$store->editDocument(static function (DOMDocument $doc): void {
		$doc->getElementsByTagName('opt1')->item(0)->getElementsByTagName('if')->item(0)->textContent = 'em3';
	});
	$rebound = $provider->values();
	check($rebound['revision'] !== $withChannel['revision'] && $rebound['roleDevices']['opt1'] === 'em3'
		&& $rebound['channels'][0]['bindings'] === $withChannel['channels'][0]['bindings'], 'Assignment drift lost the approved device.');
	$next = $write('channel', ['revision' => $rebound['revision'], 'id' => 44000, 'port' => 44001] + $channel);
	check($next['channels'][0]['bindings'] === ['LAN (em0)', 'OPT1 (em3)'] && $next['channels'][0]['id'] === 44001,
		'An explicit save did not approve the new port and assignment.');
	$removed = $write('remove', ['revision' => $next['revision'], 'id' => 44001]);
	check($removed['channels'] === [] && $removed['mld'] === 'never', 'Removal affected unrelated bridge settings.');
	$store->editDocument(static function (DOMDocument $doc): void {
		$doc->getElementsByTagName('installedpackages')->item(0)->appendChild($doc->createElement('mcastbridge'));
	});
	try {
		$provider->values();
		throw new RuntimeException('Accepted duplicate package configuration.');
	} catch (InvalidArgumentException) {}
	echo "Multicast Bridge revision, XML persistence, configuration isolation and approved device display passed.\n";
} finally {
	foreach (glob("$dir/*") as $path) {
		unlink($path);
	}
	rmdir($dir);
}
