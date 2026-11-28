<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/** Authoritative record owners are relative to one primary zone. Domain-valued RDATA is always absolute. */
final class BindRecords {
	private static function relativeOwner(string $name, string $zone): string {
		$name = strtolower($name);
		if (str_ends_with($name,'.')) {
			$name = substr($name,0,-1);
			if ($name === $zone) return '@';
			if (!str_ends_with($name,'.'.$zone)) throw new InvalidField('records','An absolute record owner must belong to this zone.');
			$name = substr($name,0,-strlen($zone)-1);
		}
		if ($name !== '@' && strlen($name.'.'.$zone) > 253) throw new InvalidField('records','The complete record owner exceeds the DNS name limit.');
		return $name;
	}

	public static function normalize(array $zone): array {
		$domain = $zone['name'];
		$types = $aliases = $targets = $rrs = $result = [];
		$types[$domain]['SOA'] = $types[$domain]['NS'] = true;
		$targets[$zone['nameserver']] = true;
		$rrs[json_encode(['@','NS',$zone['nameserver']],JSON_THROW_ON_ERROR)] = true;
		if (isset($zone['baseAddress'])) {
			$type = str_contains($zone['baseAddress'],':') ? 'AAAA' : 'A';
			$types[$domain][$type] = true;
			$rrs[json_encode(['@',$type,$zone['baseAddress']],JSON_THROW_ON_ERROR)] = true;
		}
		foreach ($zone['records'] as $row) {
			$owner = self::relativeOwner($row['owner'],$domain);
			$fqdn = $owner === '@' ? $domain : $owner.'.'.$domain;
			$type = $row['type'];
			$value = match ($type) {
				'A','AAAA'=>IpLiteral::parse($row['value'])->selector(),
				'CNAME','NS','MX'=>strtolower(rtrim($row['value'],'.')),
				'TXT'=>$row['value'],
			};
			$record = ['owner'=>$owner,'type'=>$type,'value'=>$value];
			if ($type === 'MX') $record['priority'] = $row['priority'] ?? 10;
			$key = json_encode(array_values($record),JSON_THROW_ON_ERROR);
			if (isset($rrs[$key])) throw new InvalidField('records','Remove the duplicate DNS record, including any implicit apex record.');
			$rrs[$key] = true;
			if (($type === 'CNAME' && isset($types[$fqdn])) || isset($aliases[$fqdn])) {
				throw new InvalidField('records','A CNAME must be the only record for its owner.');
			}
			$types[$fqdn][$type] = true;
			if ($type === 'CNAME') $aliases[$fqdn] = $value;
			if (in_array($type,['NS','MX'],true)) $targets[$value] = true;
			$result[] = $record;
		}
		foreach ($targets as $target=>$_) {
			$target = (string)$target;
			if (($target === $domain || str_ends_with($target,'.'.$domain)) && !isset($types[$target]['A']) && !isset($types[$target]['AAAA'])) {
				throw new InvalidField('records','An in-zone name server or mail exchanger must have an A or AAAA address.');
			}
		}
		foreach (array_keys($aliases) as $alias) {
			$visited = [];
			while (isset($aliases[$alias])) {
				if (isset($visited[$alias])) throw new InvalidField('records','CNAME records must not form a cycle.');
				$visited[$alias] = true;
				$alias = $aliases[$alias];
			}
		}
		return $result;
	}
}
