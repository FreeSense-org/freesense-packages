<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\MdnsSockets;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';

$ipv4 = "\tgroup 224.0.0.251 mode exclude\n";
$ipv6 = "\tgroup ff02::fb%epair6a scopeid 0x16 mode exclude\n";
$stale = "\tgroup 224.0.0.251 mode undefined\n";
foreach ([[$ipv4, 'ipv4', true], [$ipv6, 'ipv6', true], [$ipv4 . $ipv6, 'both', true],
	[$stale . $ipv6, 'ipv4', false], [$stale . $ipv6, 'both', false], [$ipv4, 'ipv6', false],
	[str_replace('fb%', 'fb0%', $ipv6), 'ipv6', false], [str_replace('exclude', 'undefined', $ipv6), 'ipv6', false],
	[str_replace('251', '2510', $ipv4), 'ipv4', false]] as [$listing, $family, $expected]) {
	if (MdnsSockets::joined($listing, $family) !== $expected) {
		throw new RuntimeException("Incorrect native mDNS multicast membership for $family.");
	}
}
echo "Verified active and expired multicast memberships for each address family.\n";
