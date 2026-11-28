<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A bounded, source-verified TCP/UDP exchange between the isolated WAN and LAN peers. */
if ($argc !== 10 || PHP_OS !== 'FreeBSD') {
	exit(64);
}
[, $mode, $protocol, $source, $destination, $sourcePort, $tag, $verdict, $ready, $port] = $argv;
$host = gethostname();
if (!in_array($mode, ['server','client'], true) || !in_array($protocol, ['tcp','udp'], true)
	|| !in_array($source, ['10.80.0.2','10.80.0.3','10.80.0.4','fd12:40::2','fd12:40::3','10.201.0.7','fd12:71::7'], true)
		|| $destination !== (str_contains($source, ':') ? '2001:db8:1::2' : '192.0.2.2')
	|| !in_array($port, ['30088','30089'], true) || !ctype_digit($sourcePort) || (int)$sourcePort < 49000 || (int)$sourcePort > 50000
	|| !preg_match('/\A[a-z0-9-]{1,40}\z/', $tag) || !in_array($verdict, ['pass','deny'], true)
	|| !is_string($host) || !preg_match('/\Afswan_([a-zA-Z0-9]{8})_'
		. ($mode === 'server' ? 'lan' : (in_array($source,['10.201.0.7','fd12:71::7'],true) ? 'site' : 'peer')) . '\z/', $host, $match)
	|| $ready !== '/tmp/freesense-wan.' . $match[1] . '/ready') {
	exit(64);
}
$local = str_contains($source, ':') ? "[$source]:$sourcePort" : "$source:$sourcePort";
$remote = str_contains($destination, ':') ? "$protocol://[$destination]:$port" : "$protocol://$destination:$port";
$message = "FS12-$tag\n";
$ack = "echo $tag from $local\n";
$established = $tag === 'established-across-disable' && $protocol === 'tcp' && $verdict === 'pass';
if ($mode === 'server') {
	$socket = stream_socket_server($remote, $errno, $error, STREAM_SERVER_BIND | ($protocol === 'tcp' ? STREAM_SERVER_LISTEN : 0));
	if ($socket === false || file_put_contents($ready,'ready') === false) {
		exit(1);
	}
	$read = [$socket];
	$write = $except = null;
	$count = stream_select($read, $write, $except, 1, 550000);
	if ($count !== 1 || $verdict === 'deny') {
		exit($count === 0 && $verdict === 'deny' ? 0 : 1);
	}
	if ($protocol === 'tcp') {
		$client = stream_socket_accept($socket, 2, $peer);
		if ($client === false) {
			exit(1);
		}
		stream_set_timeout($client, 2);
		$received = fgets($client, 128);
	} else {
		$received = stream_socket_recvfrom($socket, 128, 0, $peer);
	}
	if ($received !== $message || $peer !== $local) {
		exit(1);
	}
	$written = $protocol === 'tcp' ? fwrite($client, $ack) : stream_socket_sendto($socket, $ack, 0, $peer);
	if ($written !== strlen($ack)) exit(1);
	if ($established) {
		stream_set_timeout($client, 15);
		if (fgets($client, 128) !== "resume $message" || fwrite($client, $ack) !== strlen($ack)) exit(1);
	}
	exit(0);
}
$context = stream_context_create(['socket' => ['bindto' => $local]]);
$socket = @stream_socket_client($remote, $errno, $error, 2, STREAM_CLIENT_CONNECT, $context);
if ($socket === false) {
	exit($protocol === 'tcp' && $verdict === 'deny' ? 0 : 1);
}
stream_set_timeout($socket, 1);
if (fwrite($socket, $message) !== strlen($message)) {
	exit(1);
}
$reply = fgets($socket, 160);
if ($established) {
	if ($reply !== $ack || file_put_contents($ready, 'connected') === false) exit(1);
	$until = hrtime(true) + 15000000000;
	do {
		if (file_get_contents($ready) === 'resume') {
			if (fwrite($socket, "resume $message") !== strlen("resume $message")) exit(1);
			exit(fgets($socket, 160) === $ack ? 0 : 1);
		}
		usleep(50000);
	} while (hrtime(true) < $until);
	exit(1);
}
exit(($verdict === 'deny' ? $reply === false : $reply === $ack) ? 0 : 1);
