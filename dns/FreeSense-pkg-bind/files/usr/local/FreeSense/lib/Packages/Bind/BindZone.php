<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

final class BindZone {
	public static function normalize(array $row): array {
		foreach (['name','nameserver'] as $name) {
			$row[$name] = strtolower(rtrim($row[$name],'.'));
		}
		[$local,$domain] = explode('.',str_replace('@','.',rtrim($row['mailbox'],'.')),2);
		$row['mailbox'] = $local.'.'.strtolower($domain);
		if (isset($row['baseAddress'])) $row['baseAddress'] = IpLiteral::parse($row['baseAddress'])->selector();
		$row['records'] = BindRecords::normalize($row);
		return $row;
	}

	/** RFC 1982 serial arithmetic permits wrapping to zero. Bump a retained serial only when zone data changes. */
	public static function nextSerial(array $previous, array $next): int {
		$old = $previous['serial'];
		$new = $next['serial'];
		if ($old !== $new) {
			$delta = ($new - $old + 4294967296) % 4294967296;
			if ($delta >= 2147483648) throw new InvalidField('serial','Choose a DNS serial newer than the saved serial.');
			return $new;
		}
		foreach (['name','ttl','nameserver','mailbox','refresh','retry','expire','minimum','baseAddress','records'] as $key) {
			if (($previous[$key] ?? null) !== ($next[$key] ?? null)) return ($old + 1) % 4294967296;
		}
		return $old;
	}
}
