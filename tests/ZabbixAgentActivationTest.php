<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\ZabbixAgent\{AgentConfiguration,AgentMaterial,AgentPolicy,AgentService,AgentSockets,Settings};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
require dirname(__DIR__,2).'/freesense/tests/FakeSocketFacts.php';
require dirname(__DIR__,2).'/freesense/tests/FakeProcessFacts.php';
$lib = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-zabbix-agent/files/usr/local/FreeSense/lib/Packages/ZabbixAgent';
foreach (['AgentPolicy','Settings','Raw','AgentConfiguration','AgentMaterial','AgentSockets','AgentRuntime','AgentService'] as $class) require "$lib/$class.php";
function stateCheck(bool $expected, string $why): void { if (!$expected) throw new LogicException($why); }
function assertFailure(callable $operation, string $type): void {
	try { $operation(); }
	catch (Throwable $error) { if ($error instanceof $type) return; throw $error; }
	throw new LogicException('Expected passive agent rejection.');
}
$dir = realpath(sys_get_temp_dir()).'/fs-zabbix-activation-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr>'
		.'<ipaddrv6>2001:db8::1</ipaddrv6></lan></interfaces></freesense>');
	$doc = $store->document();
	$page = new Settings($store);
	$save = static fn(array $fields): array => $page->execute('save',$fields+['revision'=>Settings::snapshot($doc)['revision']],$doc);
	$ifconfig = "em1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n\tinet6 2001:db8::1/64\n";
	$net = IfconfigFixture::snapshot($ifconfig);
	$active = null;
	$reject = null;
	$service = new AgentService($store,static function() use (&$net): InterfaceSnapshot { return $net; },
		static function(?AgentPolicy $expected) use (&$active): bool {
			if ($active !== null && $active->record() !== $expected?->record()) throw new RuntimeException('Mismatched listener.');
			return $active !== null;
		}, static function(?AgentPolicy $next) use (&$active,&$reject): void {
			$active = $next?->settings['enabled'] ? $next : null;
			if ($active !== null && $active->settings['listenPort'] === $reject) throw new RuntimeException('Native port unavailable.');
		});
	$fields = ['enabled'=>true,'servers'=>['192.0.2.2','2001:db8::2'],'hostname'=>'Router.Example','bindings'=>[
		['role'=>'lan','address'=>'192.0.2.1'],['role'=>'lan','address'=>'2001:db8::1']],'listenPort'=>10050,'timeout'=>3,'startAgents'=>2];
	$a = $save($fields);
	$policy = AgentPolicy::fromDocument($doc);
	$config = AgentConfiguration::render($policy);
	$lines = explode("\n",trim($config));
	stateCheck(in_array('Server=192.0.2.2,2001:db8::2',$lines,true) && in_array('ListenIP=192.0.2.1,2001:db8::1',$lines,true)
		&& in_array('Hostname=Router.Example',$lines,true) && in_array('AllowRoot=0',$lines,true) && in_array('User=zabbix',$lines,true)
		&& in_array('TLSAccept=unencrypted',$lines,true),'Rendered passive listener/security settings differ.');
	$allowed = array_values(array_filter($lines,static fn($line): bool=>str_starts_with($line,'AllowKey=')));
	stateCheck($allowed === array_map(static fn($key): string=>'AllowKey='.$key,AgentConfiguration::ITEMS) && end($lines) === 'DenyKey=*'
		&& array_intersect(['AllowKey=*','Include=','ServerActive=','UserParameter='],array_map(static fn($line): string=>explode('=',$line)[0].'=',$lines)) === [],
		'Unbounded monitoring or active configuration reached the native daemon.');
	$owned = [51=>true,52=>true,53=>true];
	$v4 = FakeSocketFacts::row('zabbix','zabbix_agentd',51,3,'tcp4','192.0.2.1',10050);
	$v6 = FakeSocketFacts::row('zabbix','zabbix_agentd',52,4,'tcp6','2001:db8::1',10050);
	$rows = [$v4,$v6,['pid'=>53]+$v4];
	stateCheck(AgentSockets::matchSockets($policy,$owned,$rows,false),'Did not recognize inherited passive endpoints.');
	stateCheck(!AgentSockets::matchSockets($policy,$owned,[$v4],false),'Reported missing address as active.');
	stateCheck(!AgentSockets::matchSockets($policy,$owned,[...$rows,['proto'=>'udp4']+$v4],false),'Accepted an unapproved owned transport.');
	// A wildcard IPv6 socket may accept IPv4 as well (the dual-stack case); the helper reports it as tcp6 with an empty address.
	foreach ([FakeSocketFacts::row('root','foreign',79,4,'tcp6','',10050),FakeSocketFacts::row('root','foreign',79,4,'tcp4','',10050),
		FakeSocketFacts::row('root','foreign',79,4,'tcp6','::',10050),FakeSocketFacts::row('root','foreign',79,4,'tcp4','192.0.2.1',10050)] as $foreign) {
		assertFailure(fn()=>AgentSockets::matchSockets($policy,$owned,[...$rows,$foreign],true),DomainException::class);
		stateCheck(!AgentSockets::matchSockets($policy,$owned,[...$rows,$foreign],false),'Failed to detect a duplicate listening process.');
	}
	// Workers are found through the helper: the parent pid, the zabbix user and the exact process name.
	$processes = (new FakeProcessFacts())->process(51,'zabbix_agentd',['user'=>'zabbix'])->process(52,'zabbix_agentd',['user'=>'zabbix','ppid'=>51])
		->process(53,'zabbix_agentd',['user'=>'zabbix','ppid'=>51])->process(54,'zabbix_agentd',['user'=>'root','ppid'=>51]);
	stateCheck(!AgentSockets::inspect($policy,51,false,$processes,$network = new FakeSocketFacts()),'A worker owned by another user was counted.');
	$processes->process(55,'zabbix_agentd',['user'=>'zabbix','ppid'=>51]);
	$network->sockets['inet'] = [$v4,['pid'=>52]+$v4];
	$network->sockets['inet6'] = [['pid'=>52]+$v6];
	stateCheck(AgentSockets::inspect($policy,51,false,$processes,$network),'Workers and listeners were not recognized through the system facts.');
	assertFailure(function() use ($policy,$processes) { $processes->fail = true; AgentSockets::inspect($policy,51,false,$processes,new FakeSocketFacts()); },RuntimeException::class);
	stateCheck(!$service->start($doc)['running'],'A draft opened a listening port.');
	$confirmed = $service->apply($doc,$a['revision']);
	$receipt = $dir.'/zabbix-agent-approved.json';
	$previous = PrivateFile::read($receipt,16384);
	stateCheck($confirmed['running'] && $confirmed['listeners'] === $policy->listeners && !isset($confirmed['servers']),
		'Status disclosed the source allowlist or omitted a listener.');
	$b = $save(['listenPort'=>11050]+$fields);
	$service->stop();
	stateCheck($service->start($doc) === $confirmed,'Restart used an unapproved draft.');
	assertFailure(fn()=>$service->apply($doc,$a['revision']),DomainException::class);
	$reject = 11050;
	assertFailure(fn()=>$service->apply($doc,$b['revision']),RuntimeException::class);
	stateCheck($service->status() === $confirmed && PrivateFile::read($receipt,16384) === $previous,'Failed replacement did not restore the approved listener.');
	$net = IfconfigFixture::snapshot($ifconfig."em2: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
	assertFailure(fn()=>$service->start($doc),DomainException::class);
	stateCheck($service->status()['state'] === 'stopped','An ambiguous live assignment retained a listener.');
	$net = IfconfigFixture::snapshot($ifconfig);
	stateCheck($service->start($doc) === $confirmed,'Could not resume verified prior monitoring.');
	PrivateFile::replace($receipt,(string)$previous.' ');
	assertFailure(fn()=>$service->start($doc),RuntimeException::class);
	stateCheck($active === null,'A damaged approval retained live monitoring.');
	PrivateFile::replace($receipt,$previous);
	$disabled = $save(['enabled'=>false]+$fields);
	stateCheck($service->apply($doc,$disabled['revision'])['state'] === 'disabled' && !$service->start($doc)['running'],'Disabled approval reopened listeners.');
	echo "Zabbix exact item allowlist, scoped worker sockets, rollback, confirmed-only restart and stale binding withdrawal passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $name) unlink($dir.'/'.$name);
	rmdir($dir);
}
