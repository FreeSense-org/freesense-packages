<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tailscale;

/** An advertised route: an IPv4 or IPv6 subnet in CIDR notation, aligned to its network address as the 1.2 page does. */
final class Subnet {
	/** The aligned `network/prefix`, or null when the text is not a subnet. A host address needs its full prefix length. */
	public static function align(string $text): ?string {
		$text = trim($text);
		if (preg_match('~\A([0-9A-Fa-f:.]{2,45})/([0-9]{1,3})\z~', $text, $parts) !== 1) {
			return null;
		}
		$address = @inet_pton($parts[1]);
		if ($address === false) {
			return null;
		}
		$bits = strlen($address) * 8;
		$prefix = (int)$parts[2];
		if ($prefix > $bits || ($parts[2] !== '0' && $parts[2][0] === '0')) {
			return null;
		}
		$mask = '';
		for ($i = 0; $i < strlen($address); ++$i) {
			$keep = max(0, min(8, $prefix - $i * 8));
			$mask .= chr((0xFF << (8 - $keep)) & 0xFF);
		}
		return inet_ntop($address & $mask) . '/' . $prefix;
	}
}
