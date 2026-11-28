<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\Config\PrivateFile;
use FreeSense\Http\Packages\PackageRegistration;
use RuntimeException;

/** A durable policy receipt uses the same typed fields as the management API. */
final readonly class MonitorApproval {
	public function __construct(public ?string $revision,public ?MonitorPolicy $policy) {
		if (($policy===null)!==($revision===null) || ($revision!==null && !preg_match('/\A[0-9a-f]{64}\z/',$revision))) {
			throw new RuntimeException('Invalid ANDwatch approval revision.');
		}
	}

	public static function record(MonitorPolicy $policy):array {
		return ['enabled'=>$policy->enabled,'interfaces'=>$policy->rows(),'bindings'=>$policy->bindings];
	}

	public static function decode(mixed $record):MonitorPolicy {
		if (!is_array($record) || array_keys($record)!==['enabled','interfaces','bindings'] || !is_array($record['bindings'])) {
			throw new RuntimeException('Invalid ANDwatch monitor receipt.');
		}
		$fields=PackageRegistration::installed(dirname(__DIR__,4))['andwatch']->draftFields('save',[
			'enabled'=>$record['enabled'],'interfaces'=>$record['interfaces'],
		]);
		$policy=MonitorPolicy::restore($fields['enabled'],$fields['interfaces'],$record['bindings']);
		if (self::record($policy)!==$record) throw new RuntimeException('Noncanonical ANDwatch monitor receipt.');
		return $policy;
	}

	public function bytes():string {
		return json_encode(['revision'=>$this->revision,'policy'=>$this->policy===null?null:self::record($this->policy)],JSON_THROW_ON_ERROR)."\n";
	}

	public static function read(string $path):self {
		$bytes=PrivateFile::read($path,65536);
		if ($bytes===null) return new self(null,null);
		$row=json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row)!==['revision','policy'] || (!is_string($row['revision']) && $row['revision']!==null)) {
			throw new RuntimeException('Invalid ANDwatch approval.');
		}
		$approval=new self($row['revision'],$row['policy']===null?null:self::decode($row['policy']));
		if ($approval->bytes()!==$bytes) throw new RuntimeException('Noncanonical ANDwatch approval.');
		return $approval;
	}
}

