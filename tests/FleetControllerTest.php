<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Packages\Fleet\{ControllerCatalog,ControllerEndpoint,ControllerVault,EnrollmentServer,EnrollmentReply,JoinProof};
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function($name):void {
	$ns='FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$ns)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($ns)).'.php';
});
function enforce(bool $ok,string $msg):void { if (!$ok) throw new RuntimeException($msg); }
$dir=sys_get_temp_dir().'/fs-fleet-controller-'.bin2hex(random_bytes(8));mkdir($dir,0700);mkdir($dir.'/config',0700);
try {
	$store=new ConfigurationStore($dir.'/config');$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$ep=ControllerEndpoint::propose($store->document(),'192.0.2.2',9443);
	$vault=new ControllerVault($store->directory);$catalog=new ControllerCatalog($vault);$pin=bin2hex(random_bytes(32));
	enforce($catalog->view(false)['nodes'] === [] && !is_dir($vault->directory),'A dashboard read provisioned a vault.');
	mkdir($vault->directory,0700);
	enforce($catalog->view(true)['requests'] === [] && scandir($vault->directory) === ['.','..'],'A list read created private files.');
	$server=new EnrollmentServer($vault,$ep,$pin);
	$issue=function(string $name,string $instance='') use($ep,$pin,$catalog):array {
		$export=$catalog->invite($ep,$pin,$name,1,instance:$instance);
		$seed=FactorySeed::parse(file_get_contents($export['seed']),time());
		return $seed->withInvitation(fn($id,$bearer,$record)=>[$id,'Bearer '.$bearer,JoinProof::material($seed,$record,null)]);
	};
	$now=time();[$id,$auth,$material]=$issue('Monitor','synthetic-binding');
	$call=fn($method,$path,$body=[])=>$server->handle($method,'/fleet/join/'.$path,$auth,$body,'192.0.2.2',$now);
	$begin=fn()=>$call('POST','begin',['token_id'=>$id])[1];
	$nonce=random_bytes(32);$public=random_bytes(32);
	$enroll=function($begin,$instance,$good=true) use($nonce,$public,$id,$material,$pin,$call) {
		return $call('POST','enroll',['token_id'=>$id,'nonce'=>base64_encode($nonce),'node_wg_pub'=>base64_encode($public),
			'proof'=>$good?JoinProof::exchange($material,base64_decode($begin['challenge']),$nonce,$id,$public,$pin):str_repeat('2',64),
			'inventory'=>['hostname'=>'synthetic','instance_id'=>$instance]]);
	};
	enforce($server->handle('POST','/fleet/join/begin','Bearer '.str_repeat('a',43),['token_id'=>$id],'192.0.2.2',$now)[0]===401,'Invalid bearer accepted.');
	enforce($server->handle('POST','/fleet/join/begin',$auth,['token_id'=>$id],'192.0.2.3',$now)[0]===401,'Other client accepted.');
	$challenge=$begin();enforce($enroll($challenge,'other')[0]===403,'Wrong appliance binding accepted.');
	enforce($enroll($challenge,'synthetic-binding')[0]===409,'Challenge replay accepted.');
	$challenge=$begin();[$ok,$receipt]=$enroll($challenge,'synthetic-binding');$eid=$receipt['enrollment_id'];
	enforce($ok===200 && $call('GET','status/'.$eid)[1]===['state'=>'pending'],'Request missing from controller.');
	$view=$catalog->view(true);$ref=$view['requests'][0]['reference'];$revision=$view['revision'];
	$code=JoinProof::code($public,base64_decode($challenge['controller_wg_pub']),base64_decode($challenge['challenge']),$nonce);
	$key='fsk_'.bin2hex(random_bytes(6)).'_'.rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$body=['enrollment_id'=>$eid,'api_key'=>$key,'proof'=>JoinProof::completion($material,$eid,$key),'node_cert_sha256'=>bin2hex(random_bytes(32))];
	enforce($call('POST','complete',$body)[0]===409,'Unapproved callback key accepted.');
	try { $catalog->decision('approve',$ref,$revision,$code==='000000'?'000001':'000000'); throw new LogicException('Wrong comparison accepted.'); }
	catch(FreeSense\Validation\InvalidField $e) { enforce($e->field==='code','Expected comparison field failure.'); }
	enforce(!str_contains(json_encode($view),$eid) && !str_contains(json_encode($view),$auth) && !isset($view['requests'][0]['code']),'Secret controller state disclosed.');
	$catalog->decision('approve',$ref,$revision,$code);[$ok,$joined]=$call('POST','complete',$body);
	enforce($ok===200 && EnrollmentReply::verify($joined,$challenge['controller_wg_pub'])['node']===$joined['node_id'],'Node rejected approved controller response.');
	enforce($call('POST','complete',$body)===[200,$joined] && $call('GET','status/'.$eid)[1]===['state'=>'joined'],'Lost completion response changed membership.');
	$body['api_key']='fsk_'.bin2hex(random_bytes(6)).'_'.str_repeat('a',43);
	enforce($call('POST','complete',$body)[0]===403,'Different recovery key accepted.');
	$dashboard=$catalog->view(false);
	enforce(count($dashboard['nodes'])===1 && !isset($dashboard['requests'],$dashboard['invitations']) && !str_contains(json_encode($dashboard),$key),
		'Dashboard payload leaked protected operations.');
	$cipher=file_get_contents($vault->directory.'/database.bin');
	$vault->inspect(static function(array &$db): void { $db['nodes']=[]; });
	enforce($catalog->view(false) === $dashboard && $cipher === file_get_contents($vault->directory.'/database.bin'),'A read rewrote encrypted inventory.');
	enforce(!str_contains($cipher,$key) && !str_contains($cipher,$auth) && !str_contains($cipher,'synthetic-binding'),'Controller database disclosed credentials.');
	[$burnId,$burnAuth]=$issue('Five proofs');
	for ($i=0;$i<5;$i++) {
		$server->handle('POST','/fleet/join/begin',$burnAuth,['token_id'=>$burnId],$ep->peer,$now);
		[$code]=$server->handle('POST','/fleet/join/enroll',$burnAuth,['token_id'=>$burnId,'nonce'=>base64_encode($nonce),'node_wg_pub'=>base64_encode($public),
			'proof'=>str_repeat('a',64),'inventory'=>[]],$ep->peer,$now);
		enforce($code===($i===4?410:403),'Wrong-proof burn quota differs.');
	}
	echo "Scoped Fleet invitations, one-use challenge, binding, approval, custody, retry, dashboard and burn threshold passed.\n";
} finally {
	$files=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink()?rmdir($file->getPathname()):unlink($file->getPathname());
	rmdir($dir);
}
