<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\ZabbixProxy\{ProxyConfiguration,ProxyMaterial,ProxyPolicy,ProxyService,ProxySockets,Settings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
require dirname(__DIR__,2).'/freesense/tests/FakeSocketFacts.php';
require dirname(__DIR__,2).'/freesense/tests/FakeProcessFacts.php';
$prefix = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-zabbix-proxy/files/usr/local';
require __DIR__.'/fixtures/RawGateFixture.php';
foreach (['ProxyPolicy','Settings','Raw','ProxyConfiguration','ProxyMaterial','ProxySockets','ProxyRuntime','ProxyService'] as $class) require "$prefix/FreeSense/lib/Packages/ZabbixProxy/$class.php";

function proxyCheck(bool $ok, string $message): void { if (!$ok) throw new LogicException($message); }
function proxyRefuses(callable $call, string $type, ?string $field = null, string $context = ''): void {
	try { $call(); }
	catch (Throwable $error) {
		if (!$error instanceof $type || ($field !== null && !($error instanceof InvalidField && $error->field === $field))) throw $error;
		return;
	}
	throw new LogicException('Accepted an invalid Zabbix Proxy operation. '.$context);
}

$directory = realpath(sys_get_temp_dir()).'/freesense-zabbix-proxy-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$registration = PackageRegistration::installed($prefix)['zabbix-proxy'];
	foreach ([
		['page-services-zabbix-proxy','packages.zabbix-proxy:read','',true,false],
		['page-services-zabbix-proxy','packages.zabbix-proxy:write','',true,true],
		['page-services-zabbix-proxy','packages.zabbix-proxy:write','<readonly/>',true,false],
		['page-services-zabbix-proxy','packages.zabbix-agent:write','',false,false],
		['page-services-zabbix-agent','packages.zabbix-proxy:write','',false,false],
	] as [$grant,$scope,$flags,$read,$write]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'
			.hash('sha256',$token).'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$user = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		proxyCheck($user !== null && $registration->allowed($user) === $read && $registration->allowed($user,true) === $write,'Zabbix Proxy grant or scope mismatch.');
	}
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces>'
		.'<wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan>'
		.'<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6></lan></interfaces>'
		.'<ca><refid>0123456789abc</refid><descr>Lab CA</descr><crt>QUJD</crt></ca>'
		.'<cert><refid>1123456789abc</refid><descr>Proxy</descr><crt>Q0VSVA==</crt><prv>S0VZ</prv></cert>'
		.'<installedpackages><other>preserve</other></installedpackages></freesense>');
	$gate = \FreeSense\Packages\ZabbixProxy\Raw::gate($directory.'/trust/raw-trust.json');
	$page = (new Settings($store,$gate))->forIdentity(rgIdentity(['page-system-restapi-keys','page-services-zabbix-proxy','page-services-zabbix-proxy-advanced']));
	$read = fn(): array => Settings::snapshot($store->document());
	$save = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save',$fields+['revision'=>$read()['revision']],$doc));
	$initial = $page->values();
	proxyCheck(!$initial['enabled'] && $initial['serverPort'] === 10051 && $initial['listenPort'] === 10051 && $initial['proxyMode'] === 'active'
		&& $initial['configFrequency'] === 3600 && $initial['trapperTimeout'] === 300 && $initial['startTrappers'] === 5 && !$initial['startSnmpTrapper']
		&& $initial['snmpTrapperFile'] === '/var/db/zabbix-proxy/zabbix_traps.tmp' && $initial['tlsConnect'] === 'unencrypted'
		&& $initial['tlsAccept'] === ['unencrypted'] && $initial['listeners'] === [],'Unexpected fresh Zabbix Proxy defaults.');
	$fields = ['enabled'=>true,'servers'=>['Zbx.Example.TEST','2001:0db8::2'],'serverPort'=>10052,'hostname'=>'Edge-Proxy.01',
		'bindings'=>[['role'=>'lan','address'=>'192.0.2.1'],['role'=>'lan','address'=>'2001:0db8::1']],'listenPort'=>10053,'proxyMode'=>'active',
		'configFrequency'=>600,'trapperTimeout'=>60,'startTrappers'=>8,'startSnmpTrapper'=>true,'snmpTrapperFile'=>'/var/db/zabbix-proxy/traps.tmp',
		'advancedParams'=>"# poll more\nStartPollers=10\nStartDiscoverers=3\n\nCacheSize=16M"];
	$saved = $save($fields);
	proxyCheck($saved['servers'] === ['zbx.example.test','2001:db8::2'] && array_column($saved['listeners'],'address') === ['192.0.2.1','2001:db8::1']
		&& $saved['hostname'] === 'Edge-Proxy.01','Normalization of servers, listeners or case-sensitive name failed.');
	$policy = ProxyPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	proxyCheck(ProxyPolicy::fromRecord($policy->record())->record() === $policy->record(),'Approved policy replay differed.');
	$config = ProxyConfiguration::render($policy->trusting($gate),'a');
	foreach (['ProxyMode=0','Server=zbx.example.test:10052,[2001:db8::2]:10052','Hostname=Edge-Proxy.01','ListenIP=192.0.2.1,2001:db8::1','ListenPort=10053',
		'ConfigFrequency=600','TrapperTimeout=60','StartTrappers=8','AllowRoot=0','User=zabbix','TLSConnect=unencrypted','TLSAccept=unencrypted',
		'StartSNMPTrapper=1','SNMPTrapperFile=/var/db/zabbix-proxy/traps.tmp','DBName=/var/db/zabbix-proxy/proxy.db',
		"StartPollers=10\nStartDiscoverers=3\nCacheSize=16M\n"] as $line) {
		proxyCheck(str_contains($config,$line),"The proxy configuration lacks $line.");
	}
	proxyCheck(!str_contains($config,'#') && !str_contains($config,'TLSPSK') && !str_contains($config,'TLSCert'),'Unused or commented lines were rendered.');
	$passive = $save(['proxyMode'=>'passive']+$fields);
	$passiveConfig = ProxyConfiguration::render(ProxyPolicy::fromDocument($store->document())->trusting($gate),'a');
	proxyCheck($passive['proxyMode'] === 'passive' && str_contains($passiveConfig,"ProxyMode=1\nServer=zbx.example.test,2001:db8::2\n"),'Passive mode did not list the allowed servers without a port.');
	foreach ([
		['servers'=>[]], ['servers'=>['a b']], ['servers'=>['2001:db8::2','2001:0db8::2']], ['servers'=>array_map(static fn($n)=>"192.0.2.$n",range(1,17))],
		['serverPort'=>0], ['serverPort'=>65536], ['hostname'=>''], ['hostname'=>'bad name'], ['hostname'=>"x\ny"], ['hostname'=>str_repeat('a',129)],
		['bindings'=>[]], ['bindings'=>[['role'=>'lan','address'=>'0.0.0.0']]], ['bindings'=>[['role'=>'wan','address'=>'198.51.100.1']]],
		['bindings'=>[['role'=>'lan','address'=>'192.0.2.9']]], ['listenPort'=>0], ['configFrequency'=>0], ['configFrequency'=>604801],
		['trapperTimeout'=>0], ['trapperTimeout'=>301], ['startTrappers'=>1001], ['startTrappers'=>-1],
		['snmpTrapperFile'=>'/tmp/zabbix_traps.tmp'], ['snmpTrapperFile'=>'/var/db/zabbix-proxy/../x'], ['snmpTrapperFile'=>'/var/db/zabbix-proxy/a/b'],
		['advancedParams'=>'not a parameter'], ['advancedParams'=>'Include=/etc/rc.conf'], ['advancedParams'=>'user=root'], ['advancedParams'=>'LoadModule=x.so'],
		['advancedParams'=>'DBName=/etc/passwd'], ['advancedParams'=>'TLSConnect=unencrypted'], ['advancedParams'=>"Key=a\x01b"],
		['advancedParams'=>implode("\n",array_map(static fn($n)=>"Key$n=1",range(10,75)))],
	] as $bad) proxyRefuses(fn()=>$save($bad+$fields),InvalidField::class,null,json_encode($bad));
	proxyRefuses(fn()=>$save(['pskRef'=>'x']+$fields),InvalidArgumentException::class);
	proxyRefuses(fn()=>$save(['revision'=>$initial['revision']]+$fields),DomainException::class);
	// A trapper-less proxy needs no listener address.
	$quiet = $save(['startTrappers'=>0,'bindings'=>[]]+$fields);
	proxyCheck($quiet['listeners'] === [] && str_contains(ProxyConfiguration::render(ProxyPolicy::fromDocument($store->document())->trusting($gate),'a'),"ListenIP=127.0.0.1\n"),'A proxy without trappers needed a listener.');
	proxyRefuses(fn()=>$save(['bindings'=>[]]+$fields),InvalidField::class,'bindings');
	// TLS with certificates, then a PSK that never reaches the draft or the configuration.
	$tls = ['tlsConnect'=>'cert','tlsAccept'=>['cert','unencrypted'],'tlsCa'=>'0123456789abc','tlsCert'=>'1123456789abc'];
	$tlsSaved = $save($tls+$fields);
	$tlsPolicy = ProxyPolicy::fromDocument($store->document());
	$tlsConfig = ProxyConfiguration::render($tlsPolicy->trusting($gate),'b');
	proxyCheck($tlsSaved['tlsAccept'] === ['cert','unencrypted'] && array_keys($tlsSaved['availableCertificates']['cert']) === ['1123456789abc']
		&& str_contains($tlsConfig,'TLSCAFile=/var/run/freesense-zabbix-proxy-tls/b-ca.pem') && str_contains($tlsConfig,'TLSKeyFile=/var/run/freesense-zabbix-proxy-tls/b-key.pem'),'TLS settings were not kept.');
	proxyCheck((new ProxyMaterial($store))->files($tlsPolicy,$store->document()) === ['ca'=>'ABC','cert'=>'CERT','key'=>'KEY'],'Certificate material was not read from the manager.');
	$pskFields = ['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'proxy-01','psk'=>str_repeat('Ab',16)]+$fields;
	$withPsk = $save($pskFields);
	proxyCheck($withPsk['hasPsk'] === true && !str_contains(json_encode($withPsk),str_repeat('ab',16)) && !str_contains($store->read(),str_repeat('ab',16))
		&& !str_contains($store->read(),str_repeat('Ab',16)),'The pre-shared key leaked.');
	$pskPolicy = ProxyPolicy::fromDocument($store->document());
	proxyCheck((new ProxyMaterial($store))->files($pskPolicy,$store->document())['psk'] === str_repeat('ab',16)."\n"
		&& str_contains(ProxyConfiguration::render($pskPolicy->trusting($gate),'a'),"TLSPSKIdentity=proxy-01\nTLSPSKFile=/var/run/freesense-zabbix-proxy-tls/a-psk.pem"),'The PSK was not stored or rendered.');
	unset($pskFields['psk']);
	proxyCheck($save($pskFields)['hasPsk'] === true,'Saving without a key replaced the stored key.');
	$save($fields);
	foreach ([['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'x'],['tlsConnect'=>'psk','tlsAccept'=>['psk'],'psk'=>str_repeat('a',32)],
		['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'x','psk'=>str_repeat('z',32)],['tlsConnect'=>'cert','tlsAccept'=>['cert'],'tlsCert'=>'1123456789abc'],
		['tlsConnect'=>'cert','tlsAccept'=>['cert'],'tlsCa'=>'0123456789abc'],['tlsCa'=>'ffffffffffffff'],['tlsCrl'=>'0123456789abc'],['tlsCert'=>'aaaaaaaaaaaaa'],
	] as $bad) proxyRefuses(fn()=>$save($bad+$fields),InvalidField::class,null,json_encode($bad));

	// Activation: approval, restart from the approval only, rollback, stale listener withdrawal.
	$save(['tlsConnect'=>'unencrypted','tlsAccept'=>['unencrypted']]+$fields);
	$ifconfig = "em1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n\tinet6 2001:db8::1/64\n";
	$net = IfconfigFixture::snapshot($ifconfig);
	$active = null; $reject = null;
	$service = new ProxyService($store,static function() use (&$net): InterfaceSnapshot { return $net; },
		static function(?ProxyPolicy $expected) use (&$active): bool {
			if ($active !== null && $active->record() !== $expected?->record()) throw new RuntimeException('Mismatched proxy.');
			return $active !== null;
		}, static function(?ProxyPolicy $next) use (&$active,&$reject): void {
			$active = $next?->settings['enabled'] ? $next : null;
			if ($active !== null && $active->settings['listenPort'] === $reject) throw new RuntimeException('Native port unavailable.');
		});
	$doc = $store->document();
	$a = Settings::snapshot($doc);
	proxyCheck(!$service->start($doc)['running'],'A draft opened a listening port.');
	$confirmed = $service->apply($doc,$a['revision']);
	$receipt = $directory.'/zabbix-proxy-approved.json';
	$previous = PrivateFile::read($receipt,65536);
	$approved = ProxyPolicy::fromDocument($doc);
	proxyCheck($confirmed['running'] && $confirmed['listeners'] === $approved->listeners,'Status omitted a listener.');
	$b = $save(['listenPort'=>11053]+$fields);
	$service->stop();
	proxyCheck($service->start($store->document()) === $confirmed,'Restart used an unapproved draft.');
	$reject = 11053;
	proxyRefuses(fn()=>$service->apply($store->document(),$b['revision']),RuntimeException::class);
	proxyCheck($service->status() === $confirmed && PrivateFile::read($receipt,65536) === $previous,'A failed replacement did not restore the approved proxy.');
	$net = IfconfigFixture::snapshot($ifconfig."em2: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
	proxyRefuses(fn()=>$service->start($store->document()),DomainException::class);
	proxyCheck($service->status()['state'] === 'stopped','An ambiguous live assignment retained a listener.');
	$net = IfconfigFixture::snapshot($ifconfig);
	proxyCheck($service->start($store->document()) === $confirmed,'Could not resume the verified proxy.');
	PrivateFile::replace($receipt,(string)$previous.' ');
	proxyRefuses(fn()=>$service->start($store->document()),RuntimeException::class);
	proxyCheck($active === null,'A damaged approval retained a live proxy.');
	PrivateFile::replace($receipt,$previous);
	$off = $save(['enabled'=>false]+$fields);
	proxyCheck($service->apply($store->document(),$off['revision'])['state'] === 'disabled' && !$service->start($store->document())['running'],'A disabled approval reopened listeners.');

	// Sockets: workers are found through the process facts and each approved address is listened on exactly once.
	$policy = ProxyPolicy::fromDocument($store->document());
	$on = $save($fields);
	$policy = ProxyPolicy::fromDocument($store->document());
	$v4 = FakeSocketFacts::row('zabbix','zabbix_proxy',51,3,'tcp4','192.0.2.1',10053);
	$v6 = FakeSocketFacts::row('zabbix','zabbix_proxy',52,4,'tcp6','2001:db8::1',10053);
	$owned = [51=>true,52=>true];
	proxyCheck(ProxySockets::matchSockets($policy,$owned,[$v4,$v6],false) && !ProxySockets::matchSockets($policy,$owned,[$v4],false),'Listener match differed.');
	proxyCheck(!ProxySockets::matchSockets($policy,$owned,[$v4,$v6,['proto'=>'udp4']+$v4],false),'An unapproved owned transport was accepted.');
	$foreign = FakeSocketFacts::row('root','foreign',79,4,'tcp6','',10053);
	proxyRefuses(fn()=>ProxySockets::matchSockets($policy,$owned,[$v4,$v6,$foreign],true),DomainException::class);
	proxyCheck(!ProxySockets::matchSockets($policy,$owned,[$v4,$v6,$foreign],false),'A duplicate listener was missed.');
	$processes = (new FakeProcessFacts())->process(51,'zabbix_proxy',['user'=>'zabbix'])->process(52,'zabbix_proxy',['user'=>'zabbix','ppid'=>51])->process(54,'zabbix_proxy',['user'=>'root','ppid'=>51]);
	$network = new FakeSocketFacts();
	$network->sockets['inet'] = [$v4];
	$network->sockets['inet6'] = [['pid'=>52]+$v6];
	proxyCheck(ProxySockets::inspect($policy,51,false,$processes,$network),'Workers and listeners were not recognized through the system facts.');
	proxyCheck(!ProxySockets::inspect($policy,51,false,(new FakeProcessFacts())->process(51,'zabbix_proxy',['user'=>'zabbix']),$network),'A proxy without workers was reported running.');
	proxyCheck(substr_count($store->read(),'<zabbixproxylts>') === 1 && str_contains($store->read(),'<other>preserve</other>'),'Duplicated section or lost unrelated settings.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($directory);
}
echo "Zabbix Proxy settings, modes, TLS and PSK handling, advanced parameters, approval and listener ownership passed.\n";
