<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\ZabbixAgent\{AgentPolicy,Settings};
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
foreach (['AgentPolicy','Settings'] as $class) require "$prefix/FreeSense/lib/Packages/ZabbixAgent/$class.php";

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
		.'<installedpackages><other>preserve</other></installedpackages></freesense>');
	$page = new Settings($store);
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
	foreach (['serverActive','tlsAccept','userParameters'] as $unsupported) {
		zabbixRefuses(fn()=>$save([$unsupported=>'unsupported']+$fields),InvalidArgumentException::class);
	}
	zabbixCheck($saved['revision'] === $read()['revision'],'Rejected input altered the saved revision.');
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
