<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Send one host address question on a selected isolated VNET test link. */
if ($argc !== 3 || !in_array($argv[1], ['192.0.2.2','198.51.100.2','203.0.113.2','2001:db8:1::2','2001:db8:2::2','2001:db8:3::2'], true)
	|| !preg_match('/\Aepair[0-9]+b\z/', $argv[2])) {
	exit(64);
}
$v6 = str_contains($argv[1], ':');
$socket = stream_socket_server($v6 ? "udp://[$argv[1]]:5353" : "udp://$argv[1]:5353", $number, $message, STREAM_SERVER_BIND);
$packet = pack('n6', 0, 0, 1, 0, 0, 0) . "\x09lab-avahi\x05local\0" . pack('nn', $v6 ? 28 : 1, 1);
if ($socket === false || stream_socket_sendto($socket, $packet, 0, $v6 ? "[ff02::fb%$argv[2]]:5353" : '224.0.0.251:5353') !== strlen($packet)) {
	throw new RuntimeException('The Avahi host query failed.');
}
