<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Packages\Fleet\{ControllerGroups,ControllerVault,UserPage};
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function($name):void {
	$ns='FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$ns)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($ns)).'.php';
});
function enforce(bool $ok,string $msg):void { if (!$ok) throw new RuntimeException($msg); }
$dir = sys_get_temp_dir().'/fs-user-groups-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$vault=new ControllerVault($dir.'/config'); $groups=new ControllerGroups($vault);
	$members=['node-0000000000000001','node-0000000000000002','node-0000000000000003'];
	[$first,$second,$monitor]=$members;
	$vault->transaction(static function(array &$db) use ($members,$monitor): void {
		$db['identity']=['prefix'=>'fd00112233445566'];
		foreach ($members as $i=>$id) $db['nodes'][$id]=['node'=>$id,'label'=>'Branch '.$i,'hostname'=>'branch'.$i,
			'role'=>$id===$monitor?'monitor':'managed','callback'=>'credential-'.$i,'fingerprint'=>bin2hex(random_bytes(32)),'host'=>16+$i];
		$db['groups'][1]=['id'=>1,'name'=>'Offices','description'=>'','color'=>'1','members'=>$members];
	});
	$edit=static function(array $new) use ($groups): void {
		$groups->change('save',['id'=>1,'name'=>'Offices','description'=>'','color'=>'1','members'=>$new,'revision'=>$groups->view()['revision']]);
	};
	$calls=[];$during=false;
	$page=new UserPage($dir.'/config',static function(string $path,array $body,string $node) use (&$calls,&$during,$first,$second,$edit): array {
		$calls[]=[$path,$node,array_keys($body)];
		if ($during) {
			try { $edit([$first]); throw new LogicException('A group was changed during an in-flight remote request.'); } catch (DomainException) {}
		}
		if ($node===$second) return [403,(object)[]];
		$apply=$path===NodeCallback::USERS_APPLY;
		if ($apply) enforce($body['password']==='Initial test passphrase','Incorrect creation password.');
		$v=['node'=>$node,'name'=>$body['name'],'revision'=>str_repeat('f',64),'state'=>$apply?'owned':'available',
			'description'=>$apply?'Support':null,'disabled'=>$apply?false:null];
		return [200,(object)['data'=>(object)['values'=>(object)$v]]];
	});
	$doc=new DOMDocument();
	$input=['group'=>1,'name'=>'fleet-user-help','description'=>'Support','disabled'=>false];
	$view=static fn()=>$page->values()['groups'][0];
	$begin=$input+['revision'=>$view()['revision']];
	$run=$page->execute('startGroup',$begin,$doc);
	enforce($run['members']===[$first,$second] && $view()['skipped']===1 && !$calls,'Group snapshot included a monitor or contacted a peer.');
	try { $page->execute('startGroup',$begin,$doc); throw new LogicException('Stale group start allowed.'); } catch (DomainException) {}
	$claim=['group'=>1,'run'=>$run['run']];
	try { $page->execute('previewMember',$claim+['node'=>$monitor],$doc); throw new LogicException('Monitor comparison allowed.'); } catch (DomainException) {}
	$during=true;$page->execute('previewMember',$claim+['node'=>$first],$doc);$during=false;
	$page->execute('previewMember',$claim+['node'=>$second],$doc);
	$states=array_column($view()['observations'],'result');
	enforce($states===['Unclaimed','Refused'] && count($calls)===2,'Individual group drift and refusal evidence missing.');
	$approval=$page->values()['nodes'][0]['review']['approval'];
	$apply=['node'=>$first,'approval'=>$approval,'password'=>'Initial test passphrase','confirm'=>'Initial test passphrase'];
	$during=true;enforce($page->execute('apply',$apply,$doc)['result']==='Applied','Selected group member was not applied.');$during=false;
	enforce(count($calls)===3 && $calls[2][1]===$first && $view()['observations'][$first]['result']==='Applied','Group action reached an unselected firewall.');
	$page->execute('previewMember',$claim+['node'=>$first],$doc);
	$next=$page->values()['nodes'][0]['review']['approval'];
	$edit([$first,$monitor]);$edit($members);
	enforce($view()['run']===null && !isset($page->values()['nodes'][0]['review']['approval']),'Group membership change kept old approvals.');
	try { $page->execute('apply',['approval'=>$next]+$apply,$doc); throw new LogicException('ABA membership change reused review.'); } catch (DomainException) {}
	enforce(count($calls)===4 && !str_contains($vault->inspect(static fn(array $db):string=>json_encode($db)),'Initial test passphrase'),'Group apply retained a password or contacted a removed target.');
	echo "Fleet Users managed group drift, individual apply, password custody, active requests and stale membership passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
