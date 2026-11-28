<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Lldp\{LldpPolicy,LldpProtocols};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
$lib=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-lldpd/files/usr/local/FreeSense/lib/Packages/Lldp';
foreach (['LldpProtocols','LldpLinks','LldpPolicy'] as $class) require "$lib/$class.php";
function checkLldp(bool $value,string $why): void { if (!$value) throw new RuntimeException($why); }
function refusesLldp(callable $op,string $class,?string $field=null): void {
	try { $op(); }
	catch (Throwable $e) {
		if ($e instanceof $class && ($field===null || $e instanceof InvalidField && $e->field===$field)) return;
		throw $e;
	}
	throw new RuntimeException('Expected LLDP rejection for '.($field??$class));
}
$xml='<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	.'<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan><opt1><enable/><if>em2</if></opt1></interfaces>'
	.'<installedpackages><other><setting>untouched</setting></other></installedpackages></freesense>';
$doc=ConfigurationDocument::parse($xml);
$observed="em0: flags=8043<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:10\n\tinet 203.0.113.5/24\n"
	."em1: flags=8043<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:11\n\tinet 192.0.2.54/24\n\tinet 192.0.2.1/24\n\tinet6 2001:db8::1/64\n"
	."em2: flags=8043<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:12\n";
$links=IfconfigFixture::snapshot($observed);
$initial=LldpPolicy::draft($doc);
$fields=array_diff_key($initial,array_flip(['revision','availableRoles','roleDevices','approved']));
checkLldp(!$fields['enable'] && $fields['interfaces']===['lan'] && $fields['lldp_proto']==='active' && $fields['cdp_proto']==='disabled'
	&& $initial['approved']===null && LldpPolicy::fromDocument($doc)->arguments($doc,$links)===[],'Fresh defaults or selection.');
$before=$doc->saveXML();
$save=static fn(array $values,?InterfaceSnapshot $snapshot=null):array=>LldpPolicy::save($doc,LldpPolicy::draft($doc)['revision'],$values,$snapshot);
$save($fields);
checkLldp($doc->saveXML()===$before,'Fresh disabled settings created an unexpected configuration.');
$on=array_replace($fields,['enable'=>true,'agentx'=>true,'interfaces'=>['opt1','wan'],'chassis'=>'opt1']);
foreach (['interfaces'=>[], 'chassis'=>'lan*','enable'=>'yes','cdp_proto'=>'active','interfaces-missing'=>'x'] as $key=>$value) {
	refusesLldp(fn()=>$save(array_replace($on,[$key=>$value]),$links),InvalidArgumentException::class);
}
refusesLldp(fn()=>$save(array_replace($on,['interfaces'=>['opt1','opt1']]),$links),InvalidField::class,'interfaces');
refusesLldp(fn()=>$save(array_replace($on,['receiveonly'=>true]),$links),InvalidField::class,'lldp_proto');
refusesLldp(fn()=>$save(array_replace($on,['management'=>'wan']),$links),InvalidField::class,'management');
refusesLldp(fn()=>$save($on),InvalidField::class,'interfaces');
checkLldp($before===$doc->saveXML(),'An invalid edit wrote part of the settings.');
$enabled=$save($on,$links);
$policy=LldpPolicy::fromDocument($doc);
checkLldp($enabled===LldpPolicy::draft($doc) && $policy->arguments($doc,$links)===['-l','-I','em2,em0','-C','em2','-m','192.0.2.1,2001:db8::1','-x']
	&& str_contains($doc->saveXML(),'<other><setting>untouched</setting></other>'),'Roundtrip, device scope, static management identity or neighboring configuration.');
refusesLldp(fn()=>LldpPolicy::save($doc,$initial['revision'],$fields),DomainException::class);
refusesLldp(fn()=>$policy->arguments($doc,IfconfigFixture::snapshot(str_replace('02:00:00:00:00:12','02:00:00:00:00:13',$observed))),DomainException::class);
refusesLldp(fn()=>$policy->arguments($doc,IfconfigFixture::snapshot(str_replace('2001:db8::1/64','2001:db8::1/64 tentative',$observed))),InvalidField::class,'management');
refusesLldp(fn()=>$policy->arguments($doc,IfconfigFixture::snapshot($observed."\tvlan: 42 parent interface: em0\n")),InvalidField::class,'interfaces');
refusesLldp(fn()=>$policy->arguments($doc,IfconfigFixture::snapshot(str_replace('UP,BROADCAST','BROADCAST',$observed))),InvalidField::class,'interfaces');
foreach (['disabled'=>[], 'passive'=>['-c'],'passive_v2_only'=>['-cccc'],'active_v1_passive_v2'=>['-cc'],'active_v2_passive_v1'=>['-ccc'],
	'active_v2_only'=>['-ccccc']] as $mode=>$switches) {
	$values=array_replace($fields,['lldp_proto'=>'passive','cdp_proto'=>$mode]);
	checkLldp(LldpProtocols::arguments($values)===$switches,'CDP version negotiation '.$mode);
}
foreach (['lldp_proto'=>['-ll','','-l'],'edp_proto'=>['','-e','-ee'],'fdp_proto'=>['','-f','-ff'],'ndp_proto'=>['','-s','-ss']] as $key=>$modes) {
	foreach (array_combine(['disabled','passive','active'],$modes) as $mode=>$flag) {
		$values=array_replace($fields,['lldp_proto'=>'passive'],[$key=>$mode]);
		checkLldp(LldpProtocols::arguments($values)===($flag===''?[]:[$flag]),'Native protocol mapping '.$key.' '.$mode);
	}
}
$ro=array_replace($on,['receiveonly'=>true,'lldp_proto'=>'passive','cdp_proto'=>'passive_v2_only','agentx'=>false,'interfaces'=>['opt1'],'management'=>'wan']);
$save($ro,$links);
checkLldp(LldpPolicy::fromDocument($doc)->arguments($doc,$links)===['-cccc','-I','em2','-r'],'Receive-only read or advertised a management address.');
$bound=LldpPolicy::draft($doc);
$duplicate=ConfigurationDocument::parse(str_replace('<if>em0</if>','<if>em2</if>',$doc->saveXML()));
refusesLldp(fn()=>LldpPolicy::fromDocument($duplicate)->arguments($duplicate,$links),InvalidField::class,'interfaces');
refusesLldp(fn()=>LldpPolicy::save($duplicate,$bound['revision'],$ro,$links),DomainException::class);
$off=LldpPolicy::save($duplicate,LldpPolicy::draft($duplicate)['revision'],array_replace($ro,['enable'=>false]));
checkLldp($off['approved']===null && LldpPolicy::fromDocument($duplicate)->arguments($duplicate,$links)===[],'Could not disable stale approval.');
$invalid=ConfigurationDocument::parse(str_replace('<bindings>','<bindings/><bindings>',$doc->saveXML()));
refusesLldp(fn()=>LldpPolicy::draft($invalid),InvalidArgumentException::class);
echo "LLDP settings, two-mode protocol matrix, native selector arguments, explicit Ethernet roles and management ownership, persistence, stale activation and disable passed.\n";
