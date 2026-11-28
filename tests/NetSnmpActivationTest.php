<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\NetSnmp\{AgentConfiguration,AgentEngine,AgentListeners,AgentPolicy,AgentSecrets,AgentService,Settings};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
require_once dirname(__DIR__,2).'/freesense/tests/FakeSocketFacts.php';
$lib=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-net-snmp/files/usr/local/FreeSense/lib/Packages/NetSnmp';
foreach (['AgentBindings','AgentPolicy','AgentSecrets','Settings','AgentEngine','AgentConfiguration','AgentListeners','AgentService',
	'AgentRuntime'] as $file) require "$lib/$file.php";

function requireAgent(bool $ok,string $reason):void { if (!$ok) throw new RuntimeException($reason); }
function refuseAgent(callable $op,string $type):void {
	try { $op(); } catch (Throwable $error) { if ($error instanceof $type) return; throw $error; }
	throw new RuntimeException('Expected agent refusal.');
}
$dir=realpath(sys_get_temp_dir()).'/fs-snmp-check-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$store=new ConfigurationStore($dir);
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
	.'<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces></freesense>');
$doc=$store->document();
$editor=new Settings($store);
$edit=static fn(string $op,array $row):array=>$editor->execute($op,$row+['revision'=>Settings::snapshot($doc)['revision']],$doc);
$native="em0: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n\tinet6 2001:db8:1::1/64\n";
$net=IfconfigFixture::snapshot($native);
$engine=new AgentEngine($dir.'/engine-fixture.json');
$render=new AgentConfiguration(new AgentSecrets($store));
$live=null; $fail=null;
$service=new AgentService($store,static function() use (&$net):InterfaceSnapshot { return $net; },
	static function(?AgentPolicy $approved) use (&$live):array {
		if ($live===null) return [];
		if ($approved===null || $approved->record()!==$live->record()) throw new RuntimeException('Unexpected running generation.');
		return AgentListeners::listing($approved);
	},static function(?AgentPolicy $target) use (&$live,&$fail):void {
		$live=$target?->general['enabled']?$target:null;
		if ($fail!==null && $live?->host['name']===$fail) throw new RuntimeException('Synthetic post-transition failure.');
	});
try {
	requireAgent($service->start($doc)['state']==='disabled','Default installation opened an SNMP listener.');
	$general=['enabled'=>true,'maxGetbulkRepeats'=>10,'maxGetbulkResponses'=>90,'bindings'=>[
		['role'=>'lan','transport'=>'udp','address'=>'192.0.2.1','port'=>1161],
		['role'=>'lan','transport'=>'udp6','address'=>'2001:db8:1::1','port'=>1161],
	]];
	$empty=$edit('saveGeneral',$general);
	refuseAgent(fn()=>$service->apply($doc,$empty['revision']),DomainException::class);
	$community=bin2hex(random_bytes(12)); $auth=bin2hex(random_bytes(12)); $privacy=bin2hex(random_bytes(12));
	$view='.1.3.6.1.2.1.1';
	$edit('saveUser',['description'=>'','name'=>'meter','baseOid'=>$view,'authSecret'=>$auth,'privSecret'=>$privacy]);
	$edit('saveCommunity',['description'=>'','source'=>'192.0.2.2','baseOid'=>$view,'community'=>$community]);
	$a=$edit('saveCommunity',['description'=>'','source'=>'2001:db8:1::2/128','baseOid'=>$view,'community'=>$community]);
	requireAgent(!$service->start($doc)['running'],'Unapplied polling identities were enabled at boot.');
	$active=$service->apply($doc,$a['revision']);
	$approval=file_get_contents($dir.'/net-snmp-approved.json');
	requireAgent(count($active['listeners'])===2 && !str_contains($approval,$community) && !str_contains($approval,$auth)
		&& !str_contains($approval,$privacy),'Private values entered the receipt or listeners differ.');
	$own=[FakeSocketFacts::row('nobody','snmpd',77,4,'udp4','192.0.2.1',1161),FakeSocketFacts::row('nobody','snmpd',77,5,'udp6','2001:db8:1::1',1161)];
	$sockets=new FakeSocketFacts();
	$sockets->sockets=['inet'=>[$own[0]],'inet6'=>[$own[1]]];
	requireAgent(AgentListeners::match($live,77,true,true,$sockets),'The approved listener set was not recognized from the socket facts.');
	$sockets->sockets['inet6']=[];
	requireAgent(!AgentListeners::match($live,77,true,true,$sockets),'A missing IPv6 listener was accepted.');
	$sockets->sockets['inet6']=[$own[1],FakeSocketFacts::row('root','foreign',99,3,'udp6','',1161)];
	refuseAgent(fn()=>AgentListeners::match($live,77,true,true,$sockets),DomainException::class);
	$sockets->sockets['inet6']=[$own[1]];
	$sockets->sockets['unix']=[FakeSocketFacts::unix('nobody','snmpd',77,6,'/var/agentx/master')];
	requireAgent(!AgentListeners::match($live,77,true,true,$sockets),'A listening UNIX socket of the agent was accepted.');
	$sockets->fail=true;
	refuseAgent(fn()=>AgentListeners::match($live,77,true,true,$sockets),RuntimeException::class);
	$first=$engine->reserve(); $second=$engine->reserve();
	requireAgent($first['id']===$second['id'] && $first['previous']===0 && $second['previous']===1,'Engine boots or identity reset during startup.');
	$buffer=$render->render($live,$second);
	foreach (['agentAddress udp:192.0.2.1:1161,udp6:[2001:db8:1::1]:1161','maxGetbulkRepeats 10','maxGetbulkResponses 90',
		'createUser meter SHA -m 0x',' AES -m 0x','rouser meter priv -V fsUser0','com2sec6 fsCommunity1 ','group fsGroup0 v2c fsCommunity0',
		'access fsGroup1 "" v2c noauth exact fsView1 none none','engineBoots 1'] as $line) requireAgent(str_contains($buffer,$line),'Scoped native policy differs.');
	requireAgent(!str_contains($buffer,$auth) && !str_contains($buffer,$privacy) && !str_contains($buffer,' v1 ')
		&& !str_contains($buffer,'rwcommunity'),'Native config broadened authority or retained a passphrase.');
	$fail='proposed';
	$b=$edit('saveHost',['name'=>$fail,'contact'=>'contact','description'=>'Example','location'=>'North wing']);
	$service->stop(); requireAgent($service->start($doc)===$active,'Cold start activated an unapproved host or credential revision.');
	refuseAgent(fn()=>$service->apply($doc,$a['revision']),DomainException::class);
	refuseAgent(fn()=>$service->apply($doc,$b['revision']),RuntimeException::class);
	requireAgent($service->status()===$active && file_get_contents($dir.'/net-snmp-approved.json')===$approval,'Failed native launch widened approval.');
	$fail=null;
	requireAgent($service->apply($doc,$b['revision'])['revision']===$b['revision'],'Repaired launch failed.');
	$net=IfconfigFixture::snapshot($native."em1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
	refuseAgent(fn()=>$service->start($doc),DomainException::class);
	requireAgent($service->status()['state']==='stopped','Ambiguous address retained a live SNMP listener.');
	$net=IfconfigFixture::snapshot($native);
	requireAgent($service->start($doc)['running'],'Restored address did not resume approved service.');
	$off=$edit('saveGeneral',['enabled'=>false]+$general);
	requireAgent($service->apply($doc,$off['revision'])['state']==='disabled' && !$service->start($doc)['running'],'Disabled authorization was reopened.');
	PrivateFile::replace($dir.'/engine-fixture.json','{}');
	refuseAgent(fn()=>$engine->reserve(),RuntimeException::class);
	echo "Net-SNMP closed views, private credentials, engine counters, dual-stack ownership, rollback and approved reboot passed.\n";
} finally {
	foreach (glob($dir.'/net-snmp-secrets/*')?:[] as $path) unlink($path);
	if (is_dir($dir.'/net-snmp-secrets')) rmdir($dir.'/net-snmp-secrets');
	foreach (array_diff(scandir($dir),['.','..']) as $name) unlink($dir.'/'.$name);
	rmdir($dir);
}

