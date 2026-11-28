<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\NetSnmp\AgentPolicy;
use FreeSense\Packages\NetSnmp\AgentSecrets;
use FreeSense\Packages\NetSnmp\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-net-snmp/files/usr/local/FreeSense/lib/Packages/NetSnmp';
foreach (['AgentBindings','AgentPolicy','AgentSecrets','Settings'] as $name) require "$lib/$name.php";

function checkSnmp(bool $test, string $reason): void {
	if (!$test) throw new RuntimeException($reason);
}
function refuseSnmp(callable $operation, string $type): void {
	try { $operation(); } catch (Throwable $error) {
		if ($error instanceof $type) return;
		throw $error;
	}
	throw new LogicException('Accepted an invalid NET-SNMP operation.');
}

$dir = sys_get_temp_dir().'/freesense-snmp-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$registration = PackageRegistration::installed(dirname($lib,4))['net-snmp'];
	foreach ([['page-services-net-snmp','packages.net-snmp:write','',true,true],['page-services-net-snmp','packages.net-snmp:read','',true,false],
		['page-services-net-snmp','packages.net-snmp:write','<readonly/>',true,false],['page-services-net-snmp','packages.andwatch:write','',false,false],
		['page-services-nut','packages.net-snmp:write','',false,false]] as [$grant,$scope,$flags,$canRead,$canWrite]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'.hash('sha256',$token)
			.'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$principal = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		checkSnmp($principal !== null && $registration->allowed($principal) === $canRead && $registration->allowed($principal,true) === $canWrite,
			'NET-SNMP grant or key scope mismatch.');
	}
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan>'
		.'<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6></lan>'
		.'<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr></opt1></interfaces><installedpackages><unrelated>keep</unrelated></installedpackages></freesense>');
	$page = new Settings($store);
	$read = fn(): array => Settings::snapshot($store->document());
	$submit = fn(string $op,array $fields): array => $store->editDocument(fn(DOMDocument $doc): array =>
		$page->execute($op,$fields + ['revision'=>$read()['revision']],$doc));
	$before = $read();
	checkSnmp(!$before['general']['enabled'] && !$before['users'] && !$before['communities']
		&& array_column($before['availableBindings'],'role') === ['lan','lan'] && !is_dir($dir.'/net-snmp-secrets'),'An implicit listener or credential was provisioned.');
	$v4 = ['role'=>'lan','transport'=>'udp','address'=>'192.0.2.1','port'=>161];
	$v6 = ['role'=>'lan','transport'=>'udp6','address'=>'2001:0db8::1','port'=>161];
	$general = ['enabled'=>true,'bindings'=>[$v4,$v6],'maxGetbulkRepeats'=>0,'maxGetbulkResponses'=>0];
	foreach ([['bindings'=>[]],['bindings'=>[$v4,$v4]],['bindings'=>[['address'=>'0.0.0.0']+$v4]],['bindings'=>[['transport'=>'udp6']+$v4]],
		['bindings'=>[['role'=>'wan']+$v4]],['bindings'=>[['role'=>'opt1']+$v4]],['bindings'=>[['address'=>'192.0.2.2']+$v4]],['maxGetbulkRepeats'=>-1]] as $change) {
		refuseSnmp(fn() => $submit('saveGeneral',$change+$general),InvalidField::class);
	}
	$submit('saveGeneral',$general);
	refuseSnmp(fn() => AgentPolicy::fromDocument($store->document())->requireBindings($store->document()),DomainException::class);
	refuseSnmp(fn() => $submit('saveGeneral',['revision'=>$before['revision']]+$general),DomainException::class);

	$host = ['contact'=>'Network operations','name'=>'edge','location'=>'Building A #2','description'=>'Monitor "blue"'];
	refuseSnmp(fn() => $submit('saveHost',['name'=>"bad\nline"]+$host),InvalidField::class);
	$submit('saveHost',$host);
	$user = ['name'=>'operator','description'=>'Read system objects','baseOid'=>'1.3.6.1.2.1.1'];
	$auth = bin2hex(random_bytes(16)); $priv = bin2hex(random_bytes(16));
	refuseSnmp(fn() => $submit('saveUser',$user),InvalidField::class);
	refuseSnmp(fn() => $submit('saveUser',['authSecret'=>$auth]+$user),InvalidField::class);
	refuseSnmp(fn() => $submit('saveUser',['baseOid'=>'.1.3.6.1.4294967296','authSecret'=>$auth,'privSecret'=>$priv]+$user),InvalidField::class);
	$row = $submit('saveUser',$user+['authSecret'=>$auth,'privSecret'=>$priv])['users'][0];
	checkSnmp($row['baseOid'] === '.1.3.6.1.2.1.1' && !isset($row['credential']) && count($row) === 4,'Incorrect public user projection.');
	$policy = AgentPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	$ref = $policy->users[0]['credential'];
	$secrets = new AgentSecrets($store);
	$keys = $secrets->user($ref);
	$expectedKu = fn(string $value): string => sha1(substr(str_repeat($value,intdiv(1048576,strlen($value))+1),0,1048576));
	checkSnmp(hash_equals($expectedKu($auth),$keys['authKey']) && hash_equals($expectedKu($priv),$keys['privKey']),'USM master-key derivation differed.');
	$other = ['id'=>$row['id'],'description'=>'Renamed entry']+$user;
	$submit('saveUser',$other);
	checkSnmp(AgentPolicy::fromDocument($store->document())->users[0]['credential'] === $ref,'Metadata edit rotated credentials.');
	refuseSnmp(fn() => $submit('saveUser',$user+['authSecret'=>$auth,'privSecret'=>$priv]),InvalidField::class);
	checkSnmp(count(glob($dir.'/net-snmp-secrets/*')) === 1,'Rejected draft wrote a private credential.');
	$newAuth = bin2hex(random_bytes(17)); $newPriv = bin2hex(random_bytes(19));
	$submit('saveUser',$other+['authSecret'=>$newAuth,'privSecret'=>$newPriv]);
	$afterRef = AgentPolicy::fromDocument($store->document())->users[0]['credential'];
	checkSnmp($afterRef !== $ref && $secrets->user($afterRef)['authKey'] === $expectedKu($newAuth) && $secrets->user($ref) === $keys,'Rotation overwrote a confirmed credential.');

	$secret = bin2hex(random_bytes(12));
	$c = ['description'=>'Collectors','source'=>'192.0.2.0/24','baseOid'=>'.1.3.6.1.2.1'];
	foreach (['default','0.0.0.0/0','::/0','198.51.100.1/24','224.0.0.1','ff02::1','fc00::/6'] as $bad) {
		refuseSnmp(fn() => $submit('saveCommunity',['source'=>$bad,'community'=>$secret]+$c),InvalidField::class);
	}
	refuseSnmp(fn() => $submit('saveCommunity',$c),InvalidField::class);
	$crow = $submit('saveCommunity',$c+['community'=>$secret])['communities'][0];
	checkSnmp(!array_intersect(['credential','community'],array_keys($crow)),'Public community credential exposure.');
	refuseSnmp(fn() => $submit('saveCommunity',['source'=>'192.0.2.30','community'=>$secret]+$c),InvalidField::class);
	$c6 = $submit('saveCommunity',['source'=>'2001:db8::/64','community'=>$secret]+$c)['communities'][1];
	$updated = $submit('saveCommunity',['id'=>$crow['id'],'description'=>'Reviewed']+$c);
	$cRef = AgentPolicy::fromDocument($store->document())->communities[0]['credential'];
	checkSnmp($secrets->community($cRef) === $secret,'Community credential was lost.');
	foreach ([$auth,$priv,$newAuth,$newPriv,$secret,...array_values($keys)] as $hidden) {
		checkSnmp(!str_contains($store->read(),$hidden) && !str_contains(json_encode($updated,JSON_THROW_ON_ERROR),$hidden),'A public record contained protected material.');
	}
	checkSnmp(!str_contains(json_encode($updated,JSON_THROW_ON_ERROR),$cRef) && !str_contains(json_encode($updated,JSON_THROW_ON_ERROR),$afterRef),'Private references escaped.');
	foreach (glob($dir.'/net-snmp-secrets/*') as $file) checkSnmp((fileperms($file)&0777) === 0600,'Unsafe credential file mode.');
	checkSnmp((fileperms($dir.'/net-snmp-secrets')&0777) === 0700,'Unsafe credential directory mode.');
	$record = AgentPolicy::fromDocument($store->document())->record();
	checkSnmp(AgentPolicy::fromRecord($record)->record() === $record,'Approval record changed during readback.');
	foreach ([['devices'=>['lan'=>'../em1']],['extra'=>'x'],['users'=>[['authSecret'=>$auth]+$record['users'][0]]]] as $forged) {
		refuseSnmp(fn() => AgentPolicy::fromRecord($forged+$record),InvalidArgumentException::class);
	}
	$store->update(fn(string $xml): string => str_replace('<if>em1</if>','<if>em3</if>',$xml));
	refuseSnmp(fn() => AgentPolicy::fromDocument($store->document())->requireBindings($store->document()),InvalidField::class);
	refuseSnmp(fn() => $submit('saveGeneral',['revision'=>$updated['revision']]+$general),DomainException::class);
	$submit('saveGeneral',['enabled'=>false]+$general);
	$submit('removeCommunity',['id'=>$c6['id']]);
	$submit('removeCommunity',['id'=>$crow['id']]);
	$submit('removeUser',['id'=>$row['id']]);
	refuseSnmp(fn() => $submit('removeUser',['id'=>$row['id']]),InvalidField::class);
	checkSnmp(!$read()['users'] && !$read()['communities'] && !$read()['general']['enabled']
		&& str_contains($store->read(),'<unrelated>keep</unrelated>'),'Catalog removal changed unrelated configuration.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($dir);
}
echo "NET-SNMP interface bindings, protected polling identities, typed subtree/source limits, concurrent revisions, credential rotation and removal passed.\n";

