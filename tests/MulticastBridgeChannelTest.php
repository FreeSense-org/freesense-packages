<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\MulticastBridge\BridgeChannel;
use FreeSense\Packages\MulticastBridge\BridgePolicy;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__) . '/net/FreeSense-pkg-mcast-bridge/files/usr/local/FreeSense/lib/Packages/MulticastBridge/BridgeChannel.php';
require dirname(__DIR__) . '/net/FreeSense-pkg-mcast-bridge/files/usr/local/FreeSense/lib/Packages/MulticastBridge/BridgePolicy.php';
$directions = ['inbound' => ['lan', 'opt1'], 'outbound' => ['opt2'], 'static_inbound' => ['lan'], 'static_outbound' => ['opt2']];
$devices = ['lan' => 'em0', 'opt1' => 'em2', 'opt2' => 'em3'];
$channel = new BridgeChannel(4567, '239.1.2.3', 'FF15::0123', $directions);
$expected =
	"[4567]\nipv4-address = 239.1.2.3\nipv6-address = ff15::123\ninbound-interfaces = em0, em2\noutbound-interfaces = em3\nstatic-inbound-interfaces = em0\nstatic-outbound-interfaces = em3\n";
if ($channel->section($devices) !== $expected) {
	throw new RuntimeException('Dual-stack multicast configuration changed.');
}
$static = new BridgeChannel(9001, '239.1.2.5', '', ['static_inbound' => ['lan'], 'static_outbound' => ['opt1']]);
if (
	$static
	->section(
	$devices) !== "[9001]\nipv4-address = 239.1.2.5\ninbound-interfaces = em0\noutbound-interfaces = em2\nstatic-inbound-interfaces = em0\nstatic-outbound-interfaces = em2\n") {
	throw new RuntimeException('Static subscriptions need explicit traffic directions.');
}
$disabled = new BridgeChannel(9876, '239.1.2.4', '', $directions, false);
$policy = new BridgePolicy(true, [$channel, $disabled], 'quick', 'never');
if ($policy->configuration($devices) !== $expected || $policy->querierArguments() !== ['-M', 'never']
	|| $policy->roles() !== ['lan', 'opt1', 'opt2'] || (new BridgePolicy(true, [$disabled]))->configuration([]) !== null
	|| (new BridgePolicy(false, [$channel]))->roles() !== []) {
	throw new RuntimeException('Package configuration or activation changed.');
}
$bad = [
	fn() => new BridgePolicy(false, [$disabled, $disabled]),
	fn() => new BridgePolicy(true, [$channel], 'unknown'),
	fn() => $channel->section(['opt1' => 'em2', 'opt2' => 'em3']),
	fn() => $channel->section(['lan' => 'em2'] + $devices),
	fn() => new BridgeChannel(0, '239.1.2.3', '', $directions),
	fn() => new BridgeChannel(1234, '', '', $directions),
	fn() => new BridgeChannel(1234, '239.1.2.3', '', ['static_inbound' => ['lan'], 'outbound' => ['lan']]),
	fn() => new BridgeChannel(1234, '239.1.2.3', '', ['static_inbound' => ['wan']] + $directions),
];
foreach (['224.0.0.42', '192.0.2.1', '239.1.2.3/32', '255.255.255.255'] as $address) {
	$bad[] = fn() => new BridgeChannel(4567, $address, '', $directions);
}
foreach (['ff02::1', 'ff12::1', 'ff01::1', 'ff0f::123', '2001:db8::1'] as $address) {
	$bad[] = fn() => new BridgeChannel(4567, '', $address, $directions);
}
foreach ($bad as $case) {
	try {
		$case();
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('Invalid multicast channel was accepted.');
}
echo "Multicast bridge groups, membership directions and resolved devices passed.\n";
