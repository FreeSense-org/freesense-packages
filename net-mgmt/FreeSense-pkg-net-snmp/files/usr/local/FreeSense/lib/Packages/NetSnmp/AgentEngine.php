<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/** Reserve SNMPv3 replay counters before every native start, including a compensating restart. */
final readonly class AgentEngine {
	public function __construct(private string $file) {}

	public function reserve():array {
		$bytes=PrivateFile::read($this->file,256);
		if ($bytes===null) {
			$id=bin2hex(random_bytes(12));
			$previous=0;
		} else {
			$state=json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
			if (!is_array($state) || array_keys($state)!==['id','boots'] || !is_string($state['id'])
				|| !preg_match('/\A[0-9a-f]{24}\z/',$state['id']) || !is_int($state['boots']) || $state['boots']<1 || $state['boots']>=2147483646) {
				throw new RuntimeException('The SNMP engine identity or replay counter requires recovery.');
			}
			['id'=>$id,'boots'=>$previous]=$state;
		}
		PrivateFile::replace($this->file,json_encode(['id'=>$id,'boots'=>$previous+1],JSON_THROW_ON_ERROR)."\n");
		// Net-SNMP adds one to the supplied prior engineBoots value.
		return ['id'=>$id,'previous'=>$previous];
	}
}

