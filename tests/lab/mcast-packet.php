<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if (PHP_OS !== 'FreeBSD' || $argc !== 6 || !preg_match('/\Afsdisc[lox]_[a-zA-Z0-9]{8}\z/', gethostname())) {
	exit(64);
}
[, $interface, $family, $channel, $port, $token] = $argv;
if (!preg_match('/\Aepair[0-9]+b\z/', $interface) || !in_array($family, ['4', '6'], true)
	|| !in_array($channel, ['1', '2'], true) || !in_array($port, ['17500', '17501', '17502'], true)
	|| !preg_match('/\A[a-zA-Z0-9-]{1,70}\z/', $token)) {
	exit(64);
}
$side = gethostname()[6];
$addresses = ['l' => ['192.0.2.2', '2001:db8:1::2'], 'o' => ['198.51.100.2', '2001:db8:2::2'],
	'x' => ['203.0.113.2', '2001:db8:3::2']];
$v4 = $family === '4';
$bind = $v4 ? $addresses[$side][0] . ':35760' : '[' . $addresses[$side][1] . ']:35760';
$target = $v4 ? "239.192.76.$channel:$port" : "[ff15::760$channel]:$port";
$socket = stream_socket_server('udp://' . $bind, $errno, $error, STREAM_SERVER_BIND);
$payload = "FS12-MCAST-$token\n";
if (!$socket || stream_socket_sendto($socket, $payload, 0, $target) !== strlen($payload)) {
	throw new RuntimeException('Could not send the scoped multicast test packet.');
}
