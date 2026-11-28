<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use FreeSense\Network\IpLiteral;

/** Only the protected startup file receives credential material. No native option or log carries it. */
final readonly class AgentConfiguration {
	public function __construct(private AgentSecrets $secrets) {}

	public function render(AgentPolicy $policy,array $engine):string {
		$addresses=[];
		foreach ($policy->general['bindings'] as $binding) {
			['transport'=>$transport,'address'=>$address,'port'=>$port]=$binding;
			$addresses[]=$transport.':'.($transport==='udp6'?'['.$address.']':$address).':'.$port;
		}
		$lines=['agentAddress '.implode(',',$addresses),'engineID '.$engine['id'],
			'oldEngineID 0x80001f8804'.bin2hex($engine['id']),'engineBoots '.$engine['previous']];
		foreach (['maxGetbulkRepeats','maxGetbulkResponses'] as $field) {
			// Development's zero selects the daemon default.
			if ($policy->general[$field]!==0) $lines[]=$field.' '.$policy->general[$field];
		}
		foreach ($policy->users as $index=>$user) {
			$keys=$this->secrets->user($user['credential']);
			$view='fsUser'.$index;
			$lines[]='createUser '.$user['name'].' SHA -m 0x'.$keys['authKey'].' AES -m 0x'.$keys['privKey'];
			$lines[]='view '.$view.' included '.$user['baseOid'];
			$lines[]='rouser '.$user['name'].' priv -V '.$view;
		}
		$seen=[];
		foreach ($policy->communities as $index=>$row) {
			$secret=$this->secrets->community($row['credential']);
			$source=IpLiteral::parse($row['source']);
			AgentSecrets::claimSource($seen,$secret,$source);
			$group='fsGroup'.$index;
			$security='fsCommunity'.$index;
			$view='fsView'.$index;
			$lines[]=($source->version()===6?'com2sec6':'com2sec').' '.$security.' '.$source->selector().' '.$secret;
			$lines[]='group '.$group.' v2c '.$security;
			$lines[]='view '.$view.' included '.$row['baseOid'];
			$lines[]='access '.$group.' "" v2c noauth exact '.$view.' none none';
		}
		foreach (['location'=>'sysLocation','contact'=>'sysContact','name'=>'sysName','description'=>'sysDescr'] as $key=>$token) {
			if ($policy->host[$key]!=='') array_push($lines,$token.' '.$policy->host[$key],'');
		}
		return implode("\n",$lines)."\n";
	}
}

