<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Send one defined multicast DNS PTR question or answer from an isolated test peer. */
if ($argc !== 5 && $argc !== 6) {
	exit(64);
}
[$script, $source, $interface, $service, $kind] = $argv;
$v4 = in_array($source, ['192.0.2.2', '198.51.100.2', '203.0.113.2'], true);
$v6 = in_array($source, ['2001:db8:1::2', '2001:db8:2::2', '2001:db8:3::2'], true);
$port = $argv[5] ?? '5353';
if ((!$v4 && !$v6 && !(str_ends_with($source, '%' . $interface)
	&& preg_match('/\Afe80:[a-f0-9:]+%epair[0-9]+b\z/', $source)))
	|| !preg_match('/\Aepair[0-9]+b\z/', $interface) || !in_array($service, ['_ipp', '_ssh'], true)
	|| !in_array($kind, ['query', 'answer'], true) || !in_array($port, ['5353', '45353', '45354'], true)) {
	throw new InvalidArgumentException('Select a defined mDNS lab probe.');
}
function wireName(string $s): string {
	return implode('', array_map(static fn (string $label): string => chr(strlen($label)) . $label, explode('.', $s))) . "\0";
}
$name = $service . '._tcp.local';
$question = $kind === 'query';
$packet = pack('n6', 0, $question ? 0 : 0x8400, $question ? 1 : 0, $question ? 0 : 1, 0, 0)
	. wireName($name) . pack('n2', 12, 1);
if (!$question) {
	$target = wireName('FreeSenseLab.' . $name);
	$packet .= pack('Nn', 30, strlen($target)) . $target;
}
$bind = $v4 ? "udp://$source:$port" : "udp://[$source]:$port";
$destination = $v4 ? '224.0.0.251:5353' : "[ff02::fb%$interface]:5353";
$socket = stream_socket_server($bind, $errno, $message, STREAM_SERVER_BIND);
if (!$socket || stream_socket_sendto($socket, $packet, 0, $destination) !== strlen($packet)) {
	throw new RuntimeException("Could not send the synthetic record from $source.");
}
fclose($socket);
