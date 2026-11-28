<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Verify that the actual WAN carries handshake and encrypted data in both directions. */
if ($argc !== 2) {
	exit(64);
}
$dir = $argv[1];
$pcap = file_get_contents($dir . '/outside.pcap', length: 4194305);
if ($pcap === false || strlen($pcap) > 4194304 || strlen($pcap) < 24 || str_contains($pcap, 'FS12-')) {
	throw new RuntimeException('Invalid WAN capture or cleartext test payload present.');
}
$order = match (substr($pcap, 0, 4)) {
	"\xd4\xc3\xb2\xa1" => 'V',
	"\xa1\xb2\xc3\xd4" => 'N',
	default => throw new RuntimeException('Unrecognized packet capture byte order.'),
};
if (unpack($order, $pcap, 20)[1] !== 1) {
	throw new RuntimeException('Expected a capture from the physical Ethernet link.');
}
$counts = [];
for ($offset = 24; $offset < strlen($pcap);) {
	if (strlen($pcap) - $offset < 16) {
		throw new RuntimeException('Incomplete capture record.');
	}
	$size = unpack($order, $pcap, $offset + 8)[1];
	$frame = substr($pcap, $offset + 16, $size);
	$offset += 16 + $size;
	if ($size < 46 || strlen($frame) !== $size || substr($frame, 12, 2) !== "\x08\x00" || ord($frame[23]) !== 17) {
		throw new RuntimeException('Unexpected transport on the WAN capture.');
	}
	$udp = 14 + (ord($frame[14]) & 15) * 4;
	$ports = unpack('nsource/ndestination', $frame, $udp);
	$direction = match ([$ports['source'], $ports['destination']]) {
		[51821,51820] => 'in',
		[51820,51821] => 'out',
		default => throw new RuntimeException('Unexpected WAN service port.'),
	};
	$type = unpack('V', $frame, $udp + 8)[1];
	if (!in_array($type, [1,2,3,4], true)) {
		throw new RuntimeException('Unexpected WireGuard message type.');
	}
	$counts[$direction][$type] = ($counts[$direction][$type] ?? 0) + 1;
}
if (!isset($counts['in'][1], $counts['out'][2], $counts['in'][4], $counts['out'][4])) {
	throw new RuntimeException('Missing handshake or bidirectional encrypted data.');
}
$read = static fn(string $phase): array => json_decode(file_get_contents("$dir/$phase.json"), true, flags: JSON_THROW_ON_ERROR);
$before = $read('active');
$session = $read('handshake');
$retry = $read('idempotent');
$cold = $read('recovered');
if ($session['fingerprint'] !== $cold['fingerprint'] || $session['peers'][0]['fingerprint'] !== $cold['peers'][0]['fingerprint']
	|| $session['peers'][0]['lastHandshake'] < 1 || $session['peers'][0]['lastHandshake'] !== $retry['peers'][0]['lastHandshake']
	|| $before['peers'][0]['received'] >= $session['peers'][0]['received'] || $before['peers'][0]['sent'] >= $session['peers'][0]['sent']) {
	throw new RuntimeException('Tunnel identity, handshake or counter reconciliation failed.');
}
$beforePeer = $read('other-before');
$only = $read('other-after');
$resumed = $read('peer-reenabled');
$remaining = $only['peers'][0] ?? null;
$prior = $remaining === null ? null : array_column($beforePeer['peers'], null, 'fingerprint')[$remaining['fingerprint']] ?? null;
if (count($beforePeer['peers']) !== 2 || count($only['peers']) !== 1 || count($resumed['peers']) !== 2 || $prior === null
	|| $remaining['lastHandshake'] < 1 || $prior['lastHandshake'] !== $remaining['lastHandshake']
	|| $remaining['received'] <= $prior['received'] || $remaining['sent'] <= $prior['sent']
	|| $remaining['fingerprint'] === $session['peers'][0]['fingerprint']
	|| !in_array($session['peers'][0]['fingerprint'], array_column($resumed['peers'],'fingerprint'), true)) {
	throw new RuntimeException('Unchanged peer session continuity or selected peer restoration failed.');
}
echo json_encode(['wire_messages'=>$counts,'identity_and_counters_verified'=>true,'unchanged_peer_session_verified'=>true], JSON_THROW_ON_ERROR), "\n";
