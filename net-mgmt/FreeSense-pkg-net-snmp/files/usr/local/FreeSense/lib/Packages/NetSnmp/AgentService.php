<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Diagnostics\SnapshotCollector;
use RuntimeException;
use Throwable;

/** A draft never opens a polling port. CLI, rc and management invoke this owner under the configuration lock. */
final readonly class AgentService {
	private string $receipt;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $change;

	public function __construct(?ConfigurationStore $store=null,?Closure $snapshot=null,?Closure $observe=null,?Closure $change=null) {
		$store??=new ConfigurationStore('/cf/conf/freesense');
		$this->receipt=$store->directory.'/net-snmp-approved.json';
		$runtime=new AgentRuntime($store);
		$this->snapshot=$snapshot??(new SnapshotCollector())->collect(...);
		$this->observe=$observe??$runtime->observe(...);
		$this->change=$change??$runtime->reconcile(...);
	}

	private function approved():array {
		$bytes=PrivateFile::read($this->receipt,131072);
		if ($bytes===null) return ['revision'=>null,'policy'=>null];
		$row=json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row)!==['revision','policy'] || ($row['revision']===null ? $row['policy']!==null
			: !is_string($row['revision']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['revision']) || $row['policy']===null)) {
			throw new RuntimeException('Invalid SNMP approval.');
		}
		$row['policy']=$row['policy']===null?null:AgentPolicy::fromRecord($row['policy']);
		if (self::bytes($row)!==$bytes) throw new RuntimeException('Noncanonical SNMP approval.');
		return $row;
	}

	private static function bytes(array $approval):string {
		return json_encode(['revision'=>$approval['revision'],'policy'=>$approval['policy']?->record()],JSON_THROW_ON_ERROR)."\n";
	}

	private function requireReady(DOMDocument $doc,?AgentPolicy $policy):void {
		if (!$policy?->general['enabled']) return;
		$policy->requireBindings($doc);
		AgentListeners::requireAddresses($policy,($this->snapshot)());
	}

	private function intact(DOMDocument $doc,?AgentPolicy $policy):bool {
		if (!$policy?->general['enabled']) return false;
		try {
			$this->requireReady($doc,$policy);
			return ($this->observe)($policy)===AgentListeners::listing($policy);
		} catch (Throwable) { return false; }
	}

	private function restore(DOMDocument $doc,?AgentPolicy $policy):void {
		try {
			$this->requireReady($doc,$policy);
			($this->change)($policy);
		} catch (Throwable $error) {
			if (!$this->intact($doc,$policy)) ($this->change)(null);
			throw $error;
		}
	}

	public function status():array {
		$approval=$this->approved();
		$endpoints=($this->observe)($approval['policy']);
		return ['running'=>(bool)$endpoints,'state'=>$endpoints?'running':($approval['policy']?->general['enabled']?'stopped':'disabled'),
			'revision'=>$approval['revision'],'listeners'=>$endpoints];
	}

	public function apply(DOMDocument $doc,string $revision):array {
		if (!hash_equals(Settings::snapshot($doc)['revision'],$revision)) throw new DomainException('SNMP settings or interface assignments changed. Refresh before applying.');
		$policy=AgentPolicy::fromDocument($doc);
		$this->requireReady($doc,$policy);
		$before=$this->approved();
		$after=['revision'=>$revision,'policy'=>$policy];
		try {
			($this->change)($policy);
			if (self::bytes($before)!==self::bytes($after)) PrivateFile::replace($this->receipt,self::bytes($after));
		} catch (Throwable $error) {
			try {
				if (self::bytes($this->approved())!==self::bytes($before)) PrivateFile::replace($this->receipt,self::bytes($before));
				if (!$this->intact($doc,$before['policy'])) $this->restore($doc,$before['policy']);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous SNMP approval could not be restored.',previous:$recovery);
			}
			throw $error;
		}
		return $this->status();
	}

	public function start(DOMDocument $doc):array {
		$this->restore($doc,$this->approved()['policy']);
		return $this->status();
	}
	public function stop():void { ($this->change)(null); }
}

