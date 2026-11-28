<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use Throwable;

/** Coordinate monitor approval under the caller's configuration lock. */
final readonly class MonitorService {
	private string $receipt;
	private Closure $snapshot;
	private Closure $observe;
	private Closure $change;

	public function __construct(?ConfigurationStore $store=null,?Closure $snapshot=null,?Closure $observe=null,?Closure $change=null) {
		$store??=new ConfigurationStore('/cf/conf/freesense');
		$this->receipt=$store->directory.'/andwatch-approved.json';
		$runtime=new MonitorRuntime();
		$this->snapshot=$snapshot??(new SnapshotCollector())->collect(...);
		$this->observe=$observe??$runtime->observe(...);
		$this->change=$change??$runtime->reconcile(...);
	}

	public function approvedPolicy():?MonitorPolicy { return MonitorApproval::read($this->receipt)->policy; }

	private function requireReady(DOMDocument $doc,?MonitorPolicy $policy):void {
		if (!$policy?->enabled) return;
		$policy->requireUnchangedBindings($doc);
		foreach ($policy->options as $options) {
			if ($options->notifications) throw new InvalidField('interfaces','Remote change notifications are unavailable. Clear Notifications before applying these monitors.');
		}
		$devices=($this->snapshot)()->devices;
		foreach ($policy->bindings as $device) InterfaceBinding::requireLinkFlags($devices,$device);
	}

	public function status():array {
		$approved=MonitorApproval::read($this->receipt);
		$workers=($this->observe)($approved->policy);
		return ['running'=>(bool)$workers,'state'=>$workers?'running':($approved->policy?->enabled?'stopped':'disabled'),
			'revision'=>$approved->revision,'workers'=>$workers];
	}

	private function restore(DOMDocument $doc,?MonitorPolicy $policy):void {
		try {
			$this->requireReady($doc,$policy);
			($this->change)($policy);
		} catch (Throwable $error) {
			if (!$this->intact($doc,$policy)) ($this->change)(null);
			throw $error;
		}
	}

	private function intact(DOMDocument $doc,?MonitorPolicy $policy):bool {
		if (!$policy?->enabled) return false;
		try {
			$this->requireReady($doc,$policy);
			return count(($this->observe)($policy))===count($policy->bindings);
		} catch (Throwable) { return false; }
	}

	public function apply(DOMDocument $doc,string $revision):array {
		if (!hash_equals(Settings::snapshot($doc)['revision'],$revision)) throw new DomainException('The monitor settings or interface bindings changed. Refresh before applying.');
		$target=Settings::policy($doc);
		$this->requireReady($doc,$target);
		$before=MonitorApproval::read($this->receipt);
		$after=new MonitorApproval($revision,$target);
		try {
			($this->change)($target);
			if ($before->bytes()!==$after->bytes()) PrivateFile::replace($this->receipt,$after->bytes());
		} catch (Throwable $error) {
			try {
				if (MonitorApproval::read($this->receipt)->bytes()!==$before->bytes()) PrivateFile::replace($this->receipt,$before->bytes());
				if (!$this->intact($doc,$before->policy)) $this->restore($doc,$before->policy);
			} catch (Throwable $recovery) {
				throw new RuntimeException('The previous ANDwatch monitors could not all be restored.',previous:$recovery);
			}
			throw $error;
		}
		return $this->status();
	}

	public function start(DOMDocument $doc):array {
		$this->restore($doc,$this->approvedPolicy());
		return $this->status();
	}

	public function stop():void { ($this->change)(null); }
}

