<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\Bind\{BindPolicy,Settings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$dir=dirname(__DIR__).'/dns/FreeSense-pkg-bind/files/usr/local/FreeSense/lib/Packages/Bind';
foreach (['BindRecords','BindZone','BindPolicy','Settings'] as $file) require "$dir/$file.php";

function bindCheck(bool $ok,string $why): void {
	if (!$ok) throw new RuntimeException($why);
}
function bindRefuse(callable $call,string $type,?string $field=null): void {
	try { $call(); } catch (Throwable $error) {
		if (!$error instanceof $type || ($field!==null && (!$error instanceof InvalidField || $error->field!==$field))) throw $error;
		return;
	}
	throw new LogicException('Accepted an invalid authoritative DNS operation.');
}

$config=sys_get_temp_dir().'/freesense-bind-'.bin2hex(random_bytes(8));
mkdir($config,0700);
try {
	$registration = PackageRegistration::installed(dirname($dir,4))['bind'];
	foreach ([['page-services-binddns','packages.bind:write','',true,true],['page-services-binddns','packages.bind:read','',true,false],
		['page-services-binddns','packages.bind:write','<readonly/>',true,false],['page-services-binddns','packages.net-snmp:write','',false,false],
		['page-services-dnsresolver','packages.bind:write','',false,false]] as [$grant,$scope,$flags,$canRead,$canWrite]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'.hash('sha256',$token)
			.'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$user = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		bindCheck($user !== null && $registration->allowed($user) === $canRead && $registration->allowed($user,true) === $canWrite,'BIND grant or scope mismatch.');
	}
	$store=new ConfigurationStore($config);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan>'
		.'<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:0db8::1</ipaddrv6></lan>'
		.'<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr></opt1><opt2><enable/><if>em3</if><ipaddr>dhcp</ipaddr></opt2>'
		.'</interfaces><installedpackages><other>keep</other></installedpackages></freesense>');
	$page=new Settings($store);
	$read=fn(): array=>Settings::snapshot($store->document());
	$write=fn(string $op,array $params): array=>$store->editDocument(fn(DOMDocument $doc): array=>$page->execute($op,$params+['revision'=>$read()['revision']],$doc));
	$first=$read();
	bindCheck(!$first['general']['enabled'] && !$first['listeners'] && !$first['zones']
		&& array_column($first['availableBindings'],'role')===['lan','lan','opt1'],'Unexpected initial DNS listener or zone.');
	$general=['enabled'=>true,'ipVersion'=>'both','roles'=>['opt1','lan'],'port'=>5353,'hideVersion'=>true];
	foreach ([['roles'=>[]],['roles'=>['wan']],['roles'=>['opt2']],['roles'=>['opt1'],'ipVersion'=>'ipv6'],['port'=>0]] as $bad) {
		bindRefuse(fn()=>$write('saveGeneral',$bad+$general),InvalidField::class);
	}
	$bound=$write('saveGeneral',$general);
	bindCheck(array_column($bound['listeners'],'address')===['203.0.113.1','192.0.2.1','2001:db8::1'],'Wrong selected address, order or family.');
	bindRefuse(fn()=>BindPolicy::fromDocument($store->document())->requireBindings($store->document()),DomainException::class);
	bindRefuse(fn()=>$write('saveGeneral',['revision'=>$first['revision']]+$general),DomainException::class);

	$entry=static fn(string $source): array=>['source'=>$source,'description'=>''];
	$acl=['name'=>'Office','description'=>'Office clients','entries'=>[$entry('192.0.2.0/24'),$entry('2001:db8::/64')]];
	foreach ([['name'=>'Any'],['entries'=>[]],['entries'=>[$entry('::/0')]],['entries'=>[$entry('192.0.2.5/24')]],['entries'=>[$entry('192.0.2.1'),$entry('192.0.2.1/32')]]] as $bad) {
		bindRefuse(fn()=>$write('saveAcl',$bad+$acl),InvalidField::class);
	}
	$a=$write('saveAcl',$acl)['acls'][0]['id'];
	bindRefuse(fn()=>$write('saveAcl',['name'=>'office']+$acl),InvalidField::class,'name');
	$b=$write('saveAcl',['name'=>'Lab','entries'=>[$entry('203.0.113.2')]]+$acl)['acls'][1]['id'];
	bindCheck(array_column($write('orderAcls',['ids'=>[$b,$a]])['acls'],'id')===[$b,$a],'ACL order was lost.');
	$view=['name'=>'OfficeView','description'=>'','matchAcls'=>[$a]];
	$v1=$write('saveView',$view)['views'][0]['id'];
	$v2=$write('saveView',['name'=>'LabView','matchAcls'=>[$b]]+$view)['views'][1]['id'];
	bindRefuse(fn()=>$write('removeAcl',['id'=>$a]),InvalidField::class);
	bindRefuse(fn()=>$write('saveView',['recursion'=>true]+$view),InvalidArgumentException::class);
	bindRefuse(fn()=>$write('orderViews',['ids'=>[$v2]]),InvalidField::class);
	$ordered=$write('orderViews',['ids'=>[$v2,$v1]]);
	bindCheck(array_column($ordered['views'],'id')===[$v2,$v1],'View precedence was lost.');

	$rr=static fn(string $owner,string $type,string $value): array=>['owner'=>$owner,'type'=>$type,'value'=>$value];
	$records=[$rr('NS','A','192.0.2.1'),$rr('ns.office.example.','AAAA','2001:db8::1'),$rr('www','CNAME','ns.office.example.'),
		$rr('@','MX','ns.office.example'),$rr('_dmarc','TXT','visible # "value"'),$rr('*.hosts','A','192.0.2.4')];
	$zone=['enabled'=>true,'name'=>'OFFICE.EXAMPLE.','description'=>'Primary','views'=>[$v1],'ttl'=>3600,'nameserver'=>'NS.office.example.',
		'baseAddress'=>'192.0.2.9','mailbox'=>'HostMaster@OFFICE.EXAMPLE','serial'=>4294967294,'refresh'=>86400,'retry'=>7200,'expire'=>2419200,'minimum'=>3600,'records'=>$records];
	foreach ([['views'=>[]],['expire'=>86400],['records'=>[]],['records'=>[$rr('elsewhere.net.','A','192.0.2.1')]],
		['records'=>[$rr('ns','A','2001:db8::1')]],['records'=>[$rr('ns','A','192.0.2.1')+['priority'=>3]]],
		['records'=>[$rr('@','CNAME','example.net'),...$records]],['records'=>[$rr('www','A','192.0.2.2'),...$records]],
		['records'=>[...$records,$rr('one','CNAME','two.office.example'),$rr('two','CNAME','one.office.example')]],
		['records'=>[$rr('@','NS','ns.office.example'),...$records]],['records'=>[$rr('ns','A','192.0.2.1'),$rr('www','TXT',"raw\nline")]]] as $bad) {
		bindRefuse(fn()=>$write('saveZone',$bad+$zone),InvalidField::class);
	}
	$z1=$write('saveZone',$zone)['zones'][0];
	bindCheck($z1['mailbox']==='HostMaster.office.example' && $z1['records'][1]['owner']==='ns' && $z1['records'][3]['priority']===10,
		'Canonical mailbox, owner or MX default changed.');
	bindRefuse(fn()=>$write('removeView',['id'=>$v1]),InvalidField::class);
	bindRefuse(fn()=>$write('saveZone',$zone),InvalidField::class,'name');
	$z2=$write('saveZone',['views'=>[$v2]]+$zone)['zones'][1];
	bindRefuse(fn()=>$write('saveZone',['id'=>$z2['id'],'views'=>[$v1,$v2]]+$zone),InvalidField::class,'name');
	$update=['id'=>$z1['id'],'description'=>'Metadata edit']+$zone;
	bindCheck($write('saveZone',$update)['zones'][0]['serial']===4294967294,'Metadata advanced the zone serial.');
	$update['ttl']=900;
	bindCheck($write('saveZone',$update)['zones'][0]['serial']===4294967295,'Changed records did not advance the zone serial.');
	$update['serial']=0;
	$final=$write('saveZone',$update);
	bindCheck($final['zones'][0]['serial']===0,'DNS serial wrap was refused.');
	bindRefuse(fn()=>$write('saveZone',['serial'=>4294967294]+$update),InvalidField::class,'serial');
	$final=$write('orderZones',['ids'=>[$z2['id'],$z1['id']]]);
	bindCheck(array_column($final['zones'],'id')===[$z2['id'],$z1['id']],'Zone order was lost.');
	$policy=BindPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	bindCheck(BindPolicy::fromRecord($policy->record())->record()===$policy->record(),'Saved replay differs from approved authoritative policy.');
	$broken=$policy->record();
	$broken['listeners'][0]['device']='../em1';
	bindRefuse(fn()=>BindPolicy::fromRecord($broken),InvalidField::class);
	$store->update(fn(string $xml): string=>str_replace('<if>em1</if>','<if>em9</if>',$xml));
	bindRefuse(fn()=>$policy->requireBindings($store->document()),InvalidField::class,'roles');
	bindRefuse(fn()=>$write('saveGeneral',['revision'=>$final['revision']]+$general),DomainException::class);
	$write('saveGeneral',['enabled'=>false]+$general);
	$write('removeZone',['id'=>$z1['id']]); $write('removeZone',['id'=>$z2['id']]);
	$write('removeView',['id'=>$v1]); $write('removeView',['id'=>$v2]);
	$write('removeAcl',['id'=>$a]); $write('removeAcl',['id'=>$b]);
	bindCheck(!$read()['zones'] && !$read()['acls'] && !$read()['views'] && str_contains($store->read(),'<other>keep</other>'),'Unrelated configuration lost during CRUD.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($config,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($config);
}
echo "BIND dual-stack ownership, authoritative views, ACL references, record validation, serial wrap and concurrent edits passed.\n";

