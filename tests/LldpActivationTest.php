<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Lldp\{LldpPolicy,LldpService};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
$directory=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-lldpd/files/usr/local/FreeSense/lib/Packages/Lldp';
foreach (['LldpProtocols','LldpLinks','LldpPolicy','LldpService','LldpRuntime'] as $class) require "$directory/$class.php";
function mustLldp(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }
function rejectsLldp(callable $op,string $type): void {
	try { $op(); } catch (Throwable $e) { if ($e instanceof $type) return; throw $e; }
	throw new RuntimeException('Expected LLDP failure '.$type);
}
$dir=realpath(sys_get_temp_dir()).'/lldp-activation-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$store=new ConfigurationStore($dir);
$store->initialize();
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$doc=$store->document();
$native="em0: flags=8043<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:01\n\tinet 192.0.2.1/24\n";
$snapshot=IfconfigFixture::snapshot($native);
$running=null;
$refuse=null;
$changes=0;
$service=new LldpService($store,static function () use (&$snapshot): InterfaceSnapshot {return $snapshot;},
	static function () use (&$running): array { return ['running'=>$running!==null,'generation'=>$running]; },
	static function (?LldpPolicy $policy) use (&$running,&$refuse,&$changes): void {
		$id=$policy?->fields['enable'] ? LldpService::identity($policy) : null;
		if ($running!==$id) ++$changes;
		$running=$id;
		if ($refuse!==null && $id===$refuse) throw new RuntimeException('Synthetic LLDP startup refused after native preparation.');
	});
$fresh=LldpPolicy::draft($doc);
$fields=array_diff_key($fresh,array_flip(['availableRoles','revision','approved','roleDevices']));
$save=static fn(array $fields,InterfaceSnapshot $snapshot):array=>LldpPolicy::save($doc,LldpPolicy::draft($doc)['revision'],$fields,$snapshot);
try {
	mustLldp($service->start($doc)===['running'=>false,'revision'=>null,'state'=>'disabled'] && $changes===0,'Fresh boot advertised on an interface.');
	$fields['enable']=true;
	$a=$save($fields,$snapshot);
	mustLldp(!$service->start($doc)['running'],'Boot activated an unapplied first draft.');
	rejectsLldp(fn()=>$service->apply($doc,$fresh['revision']),DomainException::class);
	$applied=$service->apply($doc,$a['revision']);
	$first=$running;
	mustLldp($applied===['running'=>true,'revision'=>$a['revision'],'state'=>'running'] && $changes===1,'Apply owner or revision is inaccurate.');
	$service->apply($doc,$a['revision']);
	mustLldp($changes===1,'Idempotent Apply restarted LLDP.');
	$b=$save(array_replace($fields,['agentx'=>true]),$snapshot);
	$service->stop(); $service->start($doc);
	mustLldp($running===$first && $service->status()['revision']===$a['revision'],'Cold restart advertised an unapplied edit.');
	$refuse=LldpService::identity(LldpPolicy::fromDocument($doc));
	rejectsLldp(fn()=>$service->apply($doc,$b['revision']),RuntimeException::class);
	mustLldp($running===$first && $service->status()['revision']===$a['revision'],'Failed launch did not restore approved service.');
	$refuse=null; $service->apply($doc,$b['revision']);
	$snapshot=IfconfigFixture::snapshot(str_replace('192.0.2.1/24','192.0.2.2/24',$native));
	rejectsLldp(fn()=>$service->start($doc),InvalidField::class);
	mustLldp($running===null && $service->status()['state']==='stopped','Lost source kept LLDP advertising.');
	$snapshot=IfconfigFixture::snapshot($native);
	mustLldp($service->start($doc)['running'],'Exact source restoration did not restore LLDP.');
	$off=$save(array_replace($fields,['enable'=>false]),$snapshot);
	mustLldp($service->apply($doc,$off['revision'])['state']==='disabled' && !$service->start($doc)['running'],'Disabled LLDP returned at boot.');
	echo "LLDP approved generation, draft isolation, stale revision, idempotence, failed-start recovery, binding withdrawal, reboot and disable passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $name) {
		$file=$dir.'/'.$name;
		if (is_dir($file)) {
			foreach (array_diff(scandir($file),['.','..']) as $child) unlink($file.'/'.$child);
			rmdir($file);
		} else unlink($file);
	}
	rmdir($dir);
}
