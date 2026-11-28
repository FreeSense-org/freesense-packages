<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Softflowd\{FlowService,FlowPolicy,Settings};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
$lib=dirname(__DIR__).'/net-mgmt/FreeSense-pkg-softflowd/files/usr/local/FreeSense/lib/Packages/Softflowd';
foreach (['FlowPolicy','Settings','FlowRuntime','FlowWorker','FlowService'] as $file) require "$lib/$file.php";

function flowCheck(bool $ok,string $message):void { if (!$ok) throw new RuntimeException($message); }
function flowRefuse(callable $op,string $type):void {
	try { $op(); } catch (Throwable $error) { if ($error instanceof $type) return; throw $error; }
	throw new RuntimeException('Unexpectedly accepted flow activation.');
}
$dir=realpath(sys_get_temp_dir()).'/flow-activation-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$store=new ConfigurationStore($dir);
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if></lan><wan><enable/><if>em0</if></wan></interfaces></freesense>');
$doc=$store->document();
$fields=['enabled'=>true,'roles'=>['lan'],'host'=>'192.0.2.5','port'=>2055,'version'=>'5','flowtracking'=>'full','sample'=>0,'flowtimestamp'=>'sec'];
$native="em0: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\nem1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n";
$snapshot=IfconfigFixture::snapshot($native);
$live=[]; $refuse=null; $identity=null; $collision=false; $starts=0;
$owner=new FlowService($store,static function() use (&$snapshot):InterfaceSnapshot { return $snapshot; },
	static function(?FlowPolicy $approved) use (&$live,&$identity):array {
		if ($live && $identity!==$approved?->record()) throw new RuntimeException('Different collector or binding.');
		return $live;
	},
	static function(?FlowPolicy $target) use (&$live,&$refuse,&$identity,&$collision,&$starts):void {
		if ($collision) throw new RuntimeException('Independent target capture.');
		$starts++;
		$identity=$target?->record();
		$live=[];
		foreach ($target?->bindings??[] as $role=>$dev) {
			if ($role===$refuse) throw new RuntimeException('Synthetic failure starting the second capture.');
			$live[]=['index'=>count($live)+1,'role'=>$role,'device'=>$dev];
		}
	});
$save=static function(array $input) use ($doc):string {
	FlowPolicy::draft($input,$doc)->write($doc);
	return Settings::snapshot($doc)['revision'];
};
try {
	flowCheck($owner->start($doc)===['running'=>false,'state'=>'disabled','revision'=>null,'workers'=>[]],'A new appliance captured traffic.');
	$a=$save($fields);
	flowCheck(!$owner->start($doc)['running'],'An unapplied draft started capturing.');
	flowRefuse(fn()=>$owner->apply($doc,str_repeat('0',64)),DomainException::class);
	$single=$owner->apply($doc,$a);
	$path=$dir.'/softflowd-approved.json';
	$bytes=file_get_contents($path);
	flowCheck($single['workers']===[['index'=>1,'role'=>'lan','device'=>'em1']] && (fileperms($path)&0777)===0600,'Single-role approval shape or protections.');
	$b=$save(['roles'=>['lan','wan'],'host'=>'198.51.100.88']+$fields);
	$owner->stop();
	flowCheck($owner->start($doc)===$single,'Cold replay adopted a draft.');
	$collision=true; $before=$starts;
	try { $owner->apply($doc,$b); throw new LogicException('Expected preflight refusal.'); }
	catch (RuntimeException $failure) { flowCheck($failure->getMessage()==='Independent target capture.','Preflight refusal was hidden by needless restoration.'); }
	flowCheck($starts===$before && $owner->status()===$single && file_get_contents($path)===$bytes,'Preflight attempted to replace a healthy exporter.');
	$collision=false;
	$refuse='wan';
	flowRefuse(fn()=>$owner->apply($doc,$b),RuntimeException::class);
	flowCheck($owner->status()===$single && file_get_contents($path)===$bytes,'Partial replacement left new workers or a changed durable generation.');
	$refuse=null;
	$multi=$owner->apply($doc,$b);
	flowCheck($multi['revision']===$b && $multi['workers']===[...$single['workers'],['index'=>2,'role'=>'wan','device'=>'em0']],'Second capture lost its ordered index.');
	$receipt=file_get_contents($path);
	flowCheck($owner->apply($doc,$b)===$multi && file_get_contents($path)===$receipt,'Idempotent receipt changed.');
	$snapshot=IfconfigFixture::snapshot(str_replace('em1: flags=8043<UP','em1: flags=8042<DOWN',$native));
	flowRefuse(fn()=>$owner->start($doc),InvalidArgumentException::class);
	flowCheck($owner->status()['state']==='stopped' && file_get_contents($path)===$receipt,'Lost capture binding retained native exports or overwrote approval.');
	$snapshot=IfconfigFixture::snapshot($native);
	flowCheck($owner->start($doc)===$multi,'A restored exact binding failed to resume its approved workers.');
	$off=$save(['enabled'=>false,'roles'=>[]]+$fields);
	flowCheck($owner->apply($doc,$off)['state']==='disabled' && !$owner->start($doc)['running'],'Disabled capture returned at boot.');
	$bad=json_decode(file_get_contents($path),true,flags:JSON_THROW_ON_ERROR);
	$bad['policy']['bindings']=['wan'=>'../em0'];
	file_put_contents($path,json_encode($bad,JSON_THROW_ON_ERROR)."\n");
	flowRefuse(fn()=>$owner->start($doc),InvalidArgumentException::class);
	flowCheck(!$live,'Corrupt approval started an exporter.');
	echo "Softflowd partial two-worker failure restored prior approval, indices, stale saves, cold replay, binding loss and disabled startup passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $name) unlink($dir.'/'.$name);
	rmdir($dir);
}

