<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\MulticastBridge\ChannelCatalog;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$prefix = dirname(__DIR__) . '/net/FreeSense-pkg-mcast-bridge/files/usr/local';
foreach (['BridgeChannel', 'BridgePolicy', 'ChannelCatalog'] as $name) {
	require "$prefix/FreeSense/lib/Packages/MulticastBridge/$name.php";
}
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><if>em0</if><enable/></lan><opt1><if>em1</if><enable/></opt1></interfaces></freesense>');
$catalog = new ChannelCatalog();
$catalog->settings(['enabled' => true, 'igmp' => 'delay', 'mld' => 'quick']);
$fields = ['id' => 0, 'port' => 4567, 'enabled' => true, 'description' => 'Discovery', 'ipv4' => '239.1.2.3',
	'inbound' => [], 'outbound' => [], 'static_inbound' => ['lan'], 'static_outbound' => ['opt1']];
$catalog->save($fields, $doc);
$catalog->save(['port' => 9001] + $fields, $doc);
$catalog->save(['id' => 4567, 'port' => 4568] + $fields, $doc);
$loaded = ChannelCatalog::decode(json_encode($catalog->data(), JSON_THROW_ON_ERROR));
if ($loaded->data() !== $catalog->data() || array_column($loaded->data()['channels'], 'id') !== [4568, 9001]
	|| $loaded->policy($doc)->querierArguments() !== ['-I', 'delay']) {
	throw new RuntimeException('Saved channel, position, or querier settings changed on reload.');
}
foreach ([
	['input' => ['id' => 4568, 'port' => 9001] + $fields, 'error' => 'port'],
	['input' => array_diff_key($fields, ['ipv4' => true]), 'error' => 'ipv4'],
	['input' => ['static_inbound' => []] + $fields, 'error' => 'inbound'],
	['input' => ['ipv4' => '224.0.0.5'] + $fields, 'error' => 'ipv4'],
] as $case) {
	try {
		$loaded->save($case['input'], $doc);
	} catch (InvalidField $error) {
		if ($error->field === $case['error']) {
			continue;
		}
		throw $error;
	}
	throw new RuntimeException('Accepted invalid multicast channel edit.');
}
$loaded->remove(['id' => 9001]);
$doc->getElementsByTagName('if')->item(1)->textContent = 'em2';
try {
	$loaded->policy($doc);
	throw new RuntimeException('Reassignment silently moved an active multicast channel.');
} catch (InvalidArgumentException) {}
echo "Registered Multicast Bridge settings, device approvals, edits and restore passed.\n";
