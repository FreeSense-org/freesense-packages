<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\ZabbixAgent\{AgentConfiguration,AgentMaterial,AgentPolicy,Settings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
// The native service classes behind Settings::runtime() load on FreeBSD (the portable path never reaches them).
spl_autoload_register(static function (string $name): void {
	$ns = 'FreeSense\\Packages\\ZabbixAgent\\';
	$file = dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-zabbix-agent/files/usr/local/FreeSense/lib/Packages/ZabbixAgent/' . substr($name, strlen($ns)) . '.php';
	if (str_starts_with($name, $ns) && is_file($file)) {
		require $file;
	}
});
$prefix = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-zabbix-agent/files/usr/local';
require __DIR__.'/fixtures/RawGateFixture.php';
foreach (['AgentPolicy','Settings','Raw','AgentConfiguration','AgentMaterial'] as $class) require "$prefix/FreeSense/lib/Packages/ZabbixAgent/$class.php";

function zabbixCheck(bool $ok, string $message): void {
	if (!$ok) throw new LogicException($message);
}
function zabbixRefuses(callable $call, string $type, ?string $field = null): void {
	try { $call(); }
	catch (Throwable $error) {
		if (!$error instanceof $type || ($field !== null && !($error instanceof InvalidField && $error->field === $field))) throw $error;
		return;
	}
	throw new LogicException('Accepted an invalid passive monitoring operation.');
}

$directory = sys_get_temp_dir().'/freesense-zabbix-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$registration = PackageRegistration::installed($prefix)['zabbix-agent'];
	foreach ([
		['page-services-zabbix-agent','packages.zabbix-agent:read','',true,false],
		['page-services-zabbix-agent','packages.zabbix-agent:write','',true,true],
		['page-services-zabbix-agent','packages.zabbix-agent:write','<readonly/>',true,false],
		['page-services-zabbix-agent','packages.zabbix-proxy:write','',false,false],
		['page-services-zabbix-proxy','packages.zabbix-agent:write','',false,false],
	] as [$grant,$scope,$flags,$allowRead,$allowWrite]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'
			.hash('sha256',$token).'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$user = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		zabbixCheck($user !== null && $registration->allowed($user) === $allowRead && $registration->allowed($user,true) === $allowWrite,'Zabbix Agent grant or scope mismatch.');
	}
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces>'
		.'<wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan>'
		.'<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6><descr>Office</descr></lan>'
		.'<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr></opt1>'
		.'<opt2><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt2></interfaces>'
		.'<ca><refid>0123456789abc</refid><descr>Lab CA</descr><crt>QUJD</crt></ca>'
		.'<cert><refid>1123456789abc</refid><descr>Agent</descr><crt>Q0VSVA==</crt><prv>S0VZ</prv></cert>'
		.'<cert><refid>2123456789abc</refid><descr>No key</descr><crt>Q0VSVA==</crt></cert>'
		.'<installedpackages><other>preserve</other></installedpackages></freesense>');
	$gate = \FreeSense\Packages\ZabbixAgent\Raw::gate($directory.'/trust/raw-trust.json');
	$page = (new Settings($store,$gate))->forIdentity(rgIdentity(['page-system-restapi-keys','page-services-zabbix-agent','page-services-zabbix-agent-advanced']));
	$read = fn(): array => Settings::snapshot($store->document());
	$save = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array=>$page->execute('save',$fields+['revision'=>$read()['revision']],$doc));
	$initial = $page->values();
	zabbixCheck(!$initial['enabled'] && $initial['listenPort'] === 10050 && $initial['timeout'] === 3 && $initial['startAgents'] === 3
		&& $initial['listeners'] === [] && $initial['servers'] === [] && array_column($initial['availableBindings'],'role') === ['lan','lan','opt1'],
			'Unexpected fresh agent state or offered listener.');
	$bindings = [['role'=>'lan','address'=>'2001:0db8::1'],['role'=>'opt1','address'=>'203.0.113.1'],['role'=>'lan','address'=>'192.0.2.1']];
	$fields = ['enabled'=>true,'servers'=>['2001:0db8::2','192.0.2.21'],'hostname'=>'Edge-01.Office.EXAMPLE','bindings'=>$bindings,'listenPort'=>10050,'timeout'=>3,'startAgents'=>3];
	$saved = $save($fields);
	zabbixCheck($saved['hostname'] === $fields['hostname'] && $saved['servers'] === ['2001:db8::2','192.0.2.21']
		&& array_column($saved['listeners'],'device') === ['em1','em2','em1']
			&& array_column($saved['listeners'],'address') === ['2001:db8::1','203.0.113.1','192.0.2.1'],
			'Case-sensitive hostname, normalized source or listener order was lost.');
	$policy = AgentPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	zabbixCheck(AgentPolicy::fromRecord($policy->record())->record() === $policy->record(),'Approved passive policy replay differed.');
	zabbixRefuses(fn()=>$save(['revision'=>$initial['revision']]+$fields),DomainException::class);
	foreach ([
		['servers'=>[]], ['servers'=>['0.0.0.0']], ['servers'=>['192.0.2.0/24']], ['servers'=>['poller.example.test']],
		['servers'=>['2001:db8::2','2001:0db8::2']], ['servers'=>array_map(static fn($n)=>"192.0.2.$n",range(1,17))],
		['bindings'=>[]], ['bindings'=>[['role'=>'lan','address'=>'0.0.0.0']]], ['bindings'=>[['role'=>'lan','address'=>'::']]],
		['bindings'=>[['role'=>'wan','address'=>'198.51.100.1']]], ['bindings'=>[['role'=>'opt2','address'=>'192.0.2.1']]],
		['bindings'=>[['role'=>'opt1','address'=>'192.0.2.1']]], ['bindings'=>[...$bindings,['role'=>'lan','address'=>'2001:db8::1']]],
		['hostname'=>"Edge\nUnsafe"], ['hostname'=>str_repeat('a',129)], ['listenPort'=>0], ['listenPort'=>65536],
		['timeout'=>31], ['timeout'=>0], ['startAgents'=>0], ['startAgents'=>101],
	] as $bad) zabbixRefuses(fn()=>$save($bad+$fields),InvalidField::class);
	foreach (['unsupported','tlsMode','pskRef'] as $unsupported) {
		zabbixRefuses(fn()=>$save([$unsupported=>'unsupported']+$fields),InvalidArgumentException::class);
	}
	zabbixCheck($saved['revision'] === $read()['revision'],'Rejected input altered the saved revision.');
	// Active checks, TLS, PSK and user parameters (the pinned page's remaining fields).
	$extended = ['serverActive'=>[['host'=>'192.0.2.21','port'=>10052],['host'=>'Zbx.Example.TEST']],'refreshActiveChecks'=>60,'bufferSend'=>10,'bufferSize'=>200,
		'tlsConnect'=>'cert','tlsAccept'=>['cert','unencrypted'],'tlsCa'=>'0123456789abc','tlsCert'=>'1123456789abc',
		'userParameters'=>[['key'=>'users','command'=>'who | wc -l'],['key'=>'disk.free[*]','command'=>'df -k /']]];
	$tlsSaved = $save($extended+$fields);
	zabbixCheck($tlsSaved['serverActive'] === [['host'=>'192.0.2.21','port'=>10052],['host'=>'zbx.example.test','port'=>10051]]
		&& $tlsSaved['tlsAccept'] === ['cert','unencrypted'] && $tlsSaved['hasPsk'] === false && !isset($tlsSaved['pskRef'])
		&& array_keys($tlsSaved['availableCertificates']['cert']) === ['1123456789abc'],'Extended agent settings were not kept or offered correctly.');
	$extendedPolicy = AgentPolicy::fromDocument($store->document());
	$config = AgentConfiguration::render($extendedPolicy->trusting($gate),'a');
	foreach (['ServerActive=192.0.2.21:10052,zbx.example.test:10051','RefreshActiveChecks=60','BufferSend=10','BufferSize=200','TLSConnect=cert','TLSAccept=cert,unencrypted',
		'TLSCAFile=/var/run/freesense-zabbix-tls/a-ca.pem','TLSCertFile=/var/run/freesense-zabbix-tls/a-cert.pem','TLSKeyFile=/var/run/freesense-zabbix-tls/a-key.pem',
		"AllowKey=users\n",'AllowKey=disk.free[*]',"DenyKey=*\nUserParameter=users,who | wc -l\nUserParameter=disk.free[*],df -k /\n"] as $line) {
		zabbixCheck(str_contains($config,$line),"The agent configuration lacks $line.");
	}
	zabbixCheck(!str_contains($config,'TLSPSK') && !str_contains($config,'TLSCRLFile'),'Unused TLS options were rendered.');
	zabbixCheck(AgentConfiguration::materialNames($extendedPolicy) === ['ca','cert','key'],'Unexpected private file names.');
	$files = (new AgentMaterial($store))->files($extendedPolicy,$store->document());
	zabbixCheck($files === ['ca'=>'ABC','cert'=>'CERT','key'=>'KEY'] && AgentMaterial::digest($files) !== AgentMaterial::digest([]),'The certificate material was not read from the manager.');
	zabbixCheck(AgentPolicy::fromRecord($extendedPolicy->record())->record() === $extendedPolicy->record(),'Extended policy replay differed.');
	$pskFields = ['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'edge-01','psk'=>str_repeat('Ab',16)]+$extended+$fields;
	$withPsk = $save($pskFields);
	zabbixCheck($withPsk['hasPsk'] === true && !str_contains(json_encode($withPsk),str_repeat('ab',16)) && !str_contains($store->read(),str_repeat('ab',16))
		&& !str_contains($store->read(),str_repeat('Ab',16)),'The pre-shared key leaked into the draft or the configuration.');
	$pskPolicy = AgentPolicy::fromDocument($store->document());
	zabbixCheck((new AgentMaterial($store))->files($pskPolicy,$store->document())['psk'] === str_repeat('ab',16)."\n"
		&& str_contains(AgentConfiguration::render($pskPolicy->trusting($gate),'b'),"TLSPSKIdentity=edge-01\nTLSPSKFile=/var/run/freesense-zabbix-tls/b-psk.pem"),'The pre-shared key was not stored or rendered.');
	unset($pskFields['psk']);
	$kept = $save($pskFields);
	zabbixCheck($kept['hasPsk'] === true && AgentPolicy::fromDocument($store->document())->record()['settings']['pskRef'] === $pskPolicy->record()['settings']['pskRef'],
		'Saving without a key replaced the stored key.');
	zabbixCheck($save($extended+$fields)['hasPsk'] === false,'A PSK was kept although no PSK mode is selected.');
	foreach ([
		['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'x'], ['tlsConnect'=>'psk','tlsAccept'=>['psk'],'psk'=>str_repeat('a',32)],
		['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'x','psk'=>'not-hex-not-hex-not-hex-not-hex-xx'],
		['tlsConnect'=>'psk','tlsAccept'=>['psk'],'tlsPskIdentity'=>'x','psk'=>str_repeat('a',31)],
		['tlsCert'=>''], ['tlsCa'=>''], ['tlsCa'=>'ffffffffffffff'], ['tlsCa'=>'aaaaaaaaaaaaa'], ['tlsCert'=>'2123456789abc'], ['tlsCrl'=>'0123456789abc'],
		['tlsAccept'=>['cert','cert']], ['tlsConnect'=>'tls'], ['refreshActiveChecks'=>0], ['bufferSend'=>3601], ['bufferSize'=>1], ['bufferSize'=>65536],
		['serverActive'=>[['host'=>'192.0.2.21'],['host'=>'192.0.2.21','port'=>10051]]], ['serverActive'=>[['host'=>'0.0.0.0']]], ['serverActive'=>[['host'=>'a b']]],
		['serverActive'=>[['host'=>'a.example','port'=>0]]], ['hostname'=>''],
		['userParameters'=>[['key'=>'bad key','command'=>'id']]], ['userParameters'=>[['key'=>'k','command'=>"id\nrm"]]],
		['userParameters'=>[['key'=>'k','command'=>'  ']]], ['userParameters'=>[['key'=>'k[*]','command'=>'id'],['key'=>'K','command'=>'id']]],
		['userParameters'=>[['key'=>'k[a]','command'=>'id']]], ['userParameters'=>array_fill(0,33,['key'=>'k','command'=>'id'])],
	] as $bad) zabbixRefuses(fn()=>$save($bad+$extended+$fields),InvalidField::class);
	$store->update(static fn(string $xml): string=>str_replace('<ca><refid>0123456789abc</refid>','<ca><refid>0123456789abd</refid>',$xml));
	zabbixRefuses(fn()=>(new AgentMaterial($store))->files($extendedPolicy,$store->document()),RuntimeException::class);
	$store->update(static fn(string $xml): string=>str_replace('<ca><refid>0123456789abd</refid>','<ca><refid>0123456789abc</refid>',$xml));
	$save($fields);
	$record = $policy->record();
	foreach ([['port'=>1],['device'=>'../em1'],['family'=>'ipv4'],['role'=>'wan'],['address'=>'2001:db8::a'],['extra'=>'x']] as $bad) {
		$wrong = $record;
		$wrong['listeners'][0] = $bad+$wrong['listeners'][0];
		zabbixRefuses(fn()=>AgentPolicy::fromRecord($wrong),InvalidArgumentException::class);
	}
	$wrong = $record;
	$wrong['listeners'][2]['device'] = 'em2';
	zabbixRefuses(fn()=>AgentPolicy::fromRecord($wrong),InvalidArgumentException::class);
	$wrong = $record;
	$wrong['listeners'][0] = (object)$wrong['listeners'][0];
	zabbixRefuses(fn()=>AgentPolicy::fromRecord($wrong),InvalidArgumentException::class);
	$limits = $save(['timeout'=>30,'listenPort'=>65535,'startAgents'=>100]+$fields);
	$store->update(static fn(string $xml): string => str_replace('<if>em1</if>','<if>em9</if>',$xml));
	zabbixRefuses(fn()=>$policy->requireBindings($store->document()),InvalidField::class,'bindings');
	zabbixRefuses(fn()=>$save(['revision'=>$limits['revision']]+$fields),DomainException::class);
	$store->update(static fn(string $xml): string=>str_replace('2001:db8::1</ipaddrv6>','2001:db8::3</ipaddrv6>',$xml));
	zabbixRefuses(fn()=>$save($fields),InvalidField::class,'bindings');
	$disabled = $save(['enabled'=>false]+$fields);
	zabbixCheck(!$disabled['enabled'] && $disabled['listeners'][0]['device'] === 'em1','Withdrawal of a saved listener after an address change failed.');
	$current = $fields;
	$current['bindings'][0]['address'] = '2001:db8::3';
	zabbixCheck($save($current)['listeners'][0]['device'] === 'em9','Reselection failed to approve the updated device.');
	zabbixCheck(substr_count($store->read(),'<zabbixagentlts>') === 1 && str_contains($store->read(),'<other>preserve</other>'),
		'Duplicated variant configuration or lost unrelated settings.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($directory);
}
echo "Zabbix Agent grants, passive polling settings, dual-stack listener ownership and draft revisions passed.\n";
