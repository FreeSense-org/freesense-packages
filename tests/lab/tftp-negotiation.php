<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Read a known fixture from loopback using the server's RFC 2348 counteroffer. */
if ($argc !== 3 || !in_array($argv[1], ['127.0.0.1', '::1'], true) || !in_array($argv[2], ['1468', '512'], true)) {
	exit(64);
}
$address = $argv[1] === '::1' ? '[::1]' : $argv[1];
$socket = stream_socket_server("udp://$address:0", $errno, $error, STREAM_SERVER_BIND);
if (!$socket) {
	throw new RuntimeException('Could not create the isolated TFTP client socket.');
}
try {
	stream_set_timeout($socket, 3);
	$request = pack('n', 1) . "example.bin\0octet\0blksize\0" . "4096\0";
	if (stream_socket_sendto($socket, $request, 0, "$address:69") !== strlen($request)) {
		throw new RuntimeException('The TFTP fixture request failed.');
	}
	$ack = stream_socket_recvfrom($socket, 128, 0, $peer);
	if ($ack !== pack('n', 6) . "blksize\0" . $argv[2] . "\0" || !str_starts_with($peer, "$address:")) {
		throw new RuntimeException('Unexpected TFTP block size negotiation or transfer peer.');
	}
	$size = (int)$argv[2];
	$bytes = '';
	$block = 0;
	do {
		$acknowledge = pack('nn', 4, $block);
		if (stream_socket_sendto($socket, $acknowledge, 0, $peer) !== 4) {
			throw new RuntimeException('TFTP fixture acknowledgement failed.');
		}
		$packet = stream_socket_recvfrom($socket, $size + 5, 0, $sender);
		++$block;
		if (!is_string($packet) || strlen($packet) < 4 || strlen($packet) > $size + 4 || $sender !== $peer
			|| substr($packet, 0, 4) !== pack('nn', 3, $block) || $block > 10) {
			throw new RuntimeException('Invalid block in the negotiated TFTP transfer.');
		}
		$bytes .= substr($packet, 4);
	} while (strlen($packet) === $size + 4);
	if (stream_socket_sendto($socket, pack('nn', 4, $block), 0, $peer) !== 4 || $bytes !== file_get_contents('/tmp/reference')) {
		throw new RuntimeException('The TFTP download did not reproduce the complete managed file.');
	}
	printf("RFC 2348 client requested 4096, used %d and retrieved all %d bytes in %d blocks.\n", $size, strlen($bytes), $block);
} finally {
	fclose($socket);
}
