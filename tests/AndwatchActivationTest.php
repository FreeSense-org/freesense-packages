<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Andwatch\{MonitorApproval,MonitorPolicy,MonitorService,Settings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
$lib=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local/FreeSense/lib/Packages/Andwatch';
foreach (['CaptureOptions','MonitorPolicy','Settings','MonitorApproval','MonitorService','MonitorRuntime','MonitorStorage','MonitorWorker'] as $class) require "$lib/$class.php";

function requireMonitor(bool $ok,string $message):void { if (!$ok) throw new RuntimeException($message); }
function refuseMonitor(callable $op,string $type):void {
	try { $op(); } catch (Throwable $error) { if ($error instanceof $type) return; throw $error; }
	throw new RuntimeException('Expected monitor refusal.');
}
$dir=realpath(sys_get_temp_dir()).'/monitor-owner-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$store=new ConfigurationStore($dir);
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan><opt1><enable/><if>em1</if></opt1></interfaces></freesense>');
$doc=$store->document();
$page=new Settings($store);
$save=static fn(bool $enable,array $rows):string=>$page->execute('save',['enabled'=>$enable,'interfaces'=>$rows,'revision'=>Settings::snapshot($doc)['revision']],$doc)['revision'];
$lan=['role'=>'lan','notifications'=>false,'retentionDays'=>'30','filterMode'=>'none'];
$opt=['role'=>'opt1','notifications'=>false,'retentionDays'=>'5','filterMode'=>'custom','customFilter'=>'arp'];
$live=[]; $current=null; $fail=null; $foreign=false;
$ifconfig="em0: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\nem1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n";
$network=IfconfigFixture::snapshot($ifconfig);
$service=new MonitorService($store,static function() use (&$network):InterfaceSnapshot { return $network; },
	static function(?MonitorPolicy $expect) use (&$live,&$current):array {
		if ($live && ($expect===null || $current!==MonitorApproval::record($expect))) throw new RuntimeException('Monitor inputs differ.');
		return $live;
	},static function(?MonitorPolicy $target) use (&$live,&$current,&$fail,&$foreign):void {
		if ($foreign) throw new RuntimeException('A foreign monitor holds the device.');
		$live=[]; $current=$target===null?null:MonitorApproval::record($target);
		if ($target?->enabled) foreach ($target->bindings as $role=>$device) {
			if ($role===$fail) throw new RuntimeException('Second monitor refused its filter.');
			$live[]=['role'=>$role,'device'=>$device];
		}
	});
try {
	requireMonitor($service->approvedPolicy()===null && $service->start($doc)['state']==='disabled','Fresh installation started a monitor.');
	$a=$save(true,[$lan]);
	requireMonitor(!$service->start($doc)['running'],'A first saved draft activated.');
	refuseMonitor(fn()=>$service->apply($doc,str_repeat('0',64)),DomainException::class);
	$single=$service->apply($doc,$a);
	$path=$dir.'/andwatch-approved.json';
	$bytes=file_get_contents($path);
	requireMonitor($single['workers']===[['role'=>'lan','device'=>'em0']] && (fileperms($path)&0777)===0600,'First approval or privacy differs.');
	$b=$save(true,[['retentionDays'=>'60']+$lan,$opt]);
	$service->stop(); requireMonitor($service->start($doc)===$single,'Boot promoted a pending monitor draft.');
	$fail='opt1';
	refuseMonitor(fn()=>$service->apply($doc,$b),RuntimeException::class);
	requireMonitor($service->status()===$single && $service->approvedPolicy()->options['lan']->retentionDays===30
		&& file_get_contents($path)===$bytes,'A partial generation escaped rollback.');
	$fail=null; $foreign=true;
	try { $service->apply($doc,$b); throw new LogicException('Preflight succeeded.'); }
	catch (RuntimeException $e) { requireMonitor($e->getMessage()==='A foreign monitor holds the device.','Attested native state was needlessly restarted.'); }
	$foreign=false;
	$two=$service->apply($doc,$b);
	requireMonitor(count($two['workers'])===2 && $service->apply($doc,$b)===$two,'Two-role approval did not stabilize.');
	$bad=MonitorApproval::record($service->approvedPolicy());
	$bad['interfaces'][1]['role']='../../etc';
	refuseMonitor(fn()=>MonitorApproval::decode($bad),InvalidArgumentException::class);
	$withNotify=$save(true,[['notifications'=>true]+$lan,$opt]);
	refuseMonitor(fn()=>$service->apply($doc,$withNotify),InvalidField::class);
	requireMonitor($service->status()===$two,'An unavailable notification setting disturbed live monitors.');
	$network=IfconfigFixture::snapshot(str_replace('em1: flags=8043<UP','em1: flags=8042<DOWN',$ifconfig));
	refuseMonitor(fn()=>$service->start($doc),InvalidArgumentException::class);
	requireMonitor(!$service->status()['running'] && $service->status()['revision']===$b,'Withdrawal lost approval or retained captures.');
	$network=IfconfigFixture::snapshot($ifconfig);
	requireMonitor($service->start($doc)===$two,'Restored link did not resume the old approved policy.');
	$service->stop();
	$fail='opt1';
	refuseMonitor(fn()=>$service->start($doc),RuntimeException::class);
	requireMonitor(!$service->status()['running'] && $service->status()['revision']===$b,'Partially failed cold startup retained a monitor.');
	$fail=null;
	$off=$save(false,[$lan,$opt]);
	requireMonitor($service->apply($doc,$off)['state']==='disabled' && $service->start($doc)['workers']===[],'Disabled policy started a monitor.');
	echo "ANDwatch grouped approval, native failure compensation, unavailable notifications, binding guards, readback, receipt privacy and confirmed boot replay passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $file) unlink($dir.'/'.$file);
	rmdir($dir);
}

