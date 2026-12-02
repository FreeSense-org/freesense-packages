<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Packages\Fleet\{ControllerCatalog,ControllerEndpoint,ControllerVault,EnrollmentServer};
use FreeSense\Fleet\{EnrollmentReply,JoinProof};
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
	foreach (['attended', 'pin', 'unattended'] as $mode) {
		if ($mode === 'pin' && !sodium_crypto_aead_aes256gcm_is_available()) continue;
		$files = $catalog->invite($ep, $pin, 'Factory test', 1, mode: $mode);
		$bytes = file_get_contents($files['seed']);
		if ($mode === 'attended' && PHP_OS_FAMILY === 'BSD' && is_executable('/usr/sbin/makefs')) {
			$image = \FreeSense\Packages\Fleet\FactoryExport::image($vault, basename(dirname($files['seed'])));
			$media = file_get_contents($image);
			enforce(strlen($media) === 1474560 && substr($media,510,2) === "\x55\xaa" && str_contains($media, $bytes)
				&& !str_contains($media, trim(file_get_contents($files['operatorCode']))), 'Factory FAT image contents differ.');
		}
		$seed = FactorySeed::parse($bytes, time());
		$code = isset($files['operatorCode']) ? trim(file_get_contents($files['operatorCode'])) : null;
		$cloud = json_decode(substr(file_get_contents($files['cloudInit']), strlen("#cloud-config\n")), true, flags: JSON_THROW_ON_ERROR);
		enforce($seed->mode === $mode && $cloud['freesense']['fleet'] === json_decode($bytes, true), 'Cloud and media exports diverged.');
		enforce(($mode === 'unattended') === ($code === null) && ($code === null || !str_contains($bytes, $code)),
			'Separate Factory credential was exported with the seed.');
		$seed->withInvitation(function ($id, $bearer, $record) use ($seed, $code, $vault): void {
			$material = JoinProof::material($seed, $record, $code);
			enforce($vault->inspect(static fn(array $db): bool => hash_equals($db['invitations'][$id]['material'], base64_encode($material))),
				'Exported credentials cannot prove possession.');
		});
	}
	$factory = new \FreeSense\Packages\Fleet\FactoryPage($store);
	enforce($factory->values()['exports'] === [], 'Console-only Factory media was exposed for download.');
	$initialRevision = $vault->inspect(static fn(array $db): string => ControllerCatalog::factoryRevision($ep, $db));
	$web = $catalog->invite($ep,$pin,'Web factory',1,mode:'attended',webExport:true,expectedRevision:$initialRevision);
	try {
		$catalog->invite($ep,$pin,'Web factory',1,mode:'attended',webExport:true,expectedRevision:$initialRevision);
		throw new RuntimeException('A retried request issued a second Factory seed.');
	} catch (DomainException) {}
	$listed = $factory->values()['exports'];
	enforce(count($listed) === 1 && !str_contains(json_encode($listed), 'FLT-'), 'Factory listing disclosed credentials.');
	$filename = $listed[0]['reference'].'-fleet-join.conf';
	$stream = fopen('php://memory','w+b');
	$download = $factory->download($filename);
	enforce($download !== null && $download->copyTo($stream) > 0 && rewind($stream)
		&& stream_get_contents($stream) === file_get_contents($web['seed']), 'The Factory page returned the wrong installer seed.');
	fclose($stream);
	enforce($factory->download('../operator-code') === null, 'Factory download accepted a path.');
	$catalog->decision('withdraw',$listed[0]['reference'],$catalog->view(true)['revision'],null);
	enforce($factory->download($filename) === null && $factory->values()['exports'] === [], 'Withdrawn Factory media remained downloadable.');
	$vault->inspect(static fn(array $db) => \FreeSense\Packages\Fleet\FactoryExport::prune($vault,$db,time()));
	enforce(!file_exists($web['seed']) && is_file($files['seed']), 'Export retirement crossed the console custody boundary.');
	try {
		$catalog->invite($ep, $pin, 'Unbound automatic', 1, automatic: true);
		throw new RuntimeException('Automatic enrollment requires machine binding.');
	} catch (InvalidArgumentException) {}
	$multi = ControllerEndpoint::propose($store->document(), '192.0.2.2, 192.0.2.3', 9443);
	$second = $catalog->invite($multi, $pin, 'Second node', 1, client:'192.0.2.3');
	FactorySeed::parse(file_get_contents($second['seed']), time())->withInvitation(function ($id, $bearer) use ($multi, $pin, $vault): void {
		$server = new EnrollmentServer($vault, $multi, $pin);
		foreach (['192.0.2.2'=>401,'192.0.2.3'=>200,'192.0.2.4'=>401] as $source=>$expected) {
			enforce($server->handle('POST', '/fleet/join/begin', 'Bearer ' . $bearer, ['token_id'=>$id], $source, time())[0] === $expected,
				'Individual invitation source binding changed.');
		}
	});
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
	try { $catalog->decision('approveManaged',$ref,$revision,$code); throw new LogicException('A monitor request could be escalated.'); }
	catch (DomainException) {}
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
	try { $catalog->invite($ep,$pin,'Automatic managed',1,instance:'example',automatic:true,role:'managed'); throw new LogicException('Unattended managed approval accepted.'); }
	catch (InvalidArgumentException) {}
	$export = $catalog->invite($ep,$pin,'Managed',1,role:'managed');
	$seed = FactorySeed::parse(file_get_contents($export['seed']),time());
	enforce($seed->role === 'managed','Factory export lost its managed role.');
	$seed->withInvitation(function ($id,$bearer,$record) use ($server,$ep,$pin,$catalog,$seed,$now): void {
		$request = fn($route,$body) => $server->handle('POST','/fleet/join/'.$route,'Bearer '.$bearer,$body,$ep->peer,$now);
		$material = JoinProof::material($seed,$record,null);
		$nonce = random_bytes(32); $pub = random_bytes(32);
		foreach (['monitor','managed'] as $role) {
			[, $begin] = $request('begin',['token_id'=>$id]);
			enforce($begin['role'] === 'managed','The pinned offer lost its declared role.');
			$challenge = base64_decode($begin['challenge']);
			[$code,$result] = $request('enroll',['token_id'=>$id,'nonce'=>base64_encode($nonce),'node_wg_pub'=>base64_encode($pub),
				'proof'=>JoinProof::exchange($material,$challenge,$nonce,$id,$pub,$pin,$role),'inventory'=>[]]);
			enforce($code === ($role === 'managed' ? 200 : 403),'A proof could cross roles.');
		}
		$view = $catalog->view(true); $pending = $view['requests'][0];
		$code = JoinProof::code($pub,base64_decode($begin['controller_wg_pub']),$challenge,$nonce);
		enforce($pending['role'] === 'managed' && $pending['state'] === 'pending','Managed invitation bypassed operator consent.');
		try { $catalog->decision('approve',$pending['reference'],$view['revision'],$code); throw new LogicException('Monitor approval accepted for managed authority.'); }
		catch (DomainException) {}
		$catalog->decision('approveManaged',$pending['reference'],$view['revision'],$code);
		$eid = $result['enrollment_id'];
		$key = 'fsk_'.bin2hex(random_bytes(6)).'_'.rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		[$code,$reply] = $request('complete',['enrollment_id'=>$eid,'api_key'=>$key,'proof'=>JoinProof::completion($material,$eid,$key),'node_cert_sha256'=>bin2hex(random_bytes(32))]);
		enforce($code === 200 && EnrollmentReply::verify($reply,$begin['controller_wg_pub'],'managed')['role'] === 'managed','Approved managed receipt was lost.');
	});
	// Removal is scoped to the selected node and also retires replayable completion and targeting records.
	$nodeId = $joined['node_id'];
	$vault->transaction(static function (array &$db) use ($nodeId): void {
		$db['groups'][7] = ['name'=>'Branch','members'=>[$nodeId]];
		$db['dnsTemplates']['example'] = ['targets'=>['n:'.$nodeId,'g:7']];
		$db['dnsClaims']['example'][$nodeId] = true;
	});
	$rev = $catalog->view(true)['revision'];
	try { $catalog->retire($nodeId,str_repeat('0',64), static fn()=>throw new LogicException('Stale removal ran.')); throw new LogicException('Stale removal succeeded.'); }
	catch (DomainException) {}
	$revoked = null;
	$vault->transaction(static function(array &$db) use ($nodeId): void { $db['nodes'][$nodeId]['userPending'] = ['until'=>time()+30]; });
	try { $catalog->retire($nodeId,$rev,static fn()=>throw new LogicException('Active account operation was revoked.')); throw new LogicException('Retired a busy node.'); } catch (DomainException) {}
	$vault->transaction(static function(array &$db) use ($nodeId): void { unset($db['nodes'][$nodeId]['userPending']); });
	$catalog->retire($nodeId,$rev,static function(array $node) use (&$revoked):void { $revoked = $node['node']; });
	$vault->inspect(static function(array $db) use($nodeId,$revoked,$eid):void {
		enforce($revoked === $nodeId && count($db['nodes']) === 1 && !isset($db['nodes'][$nodeId]) && !isset($db['requests'][$eid]), 'Removal lost its node boundary.');
		enforce($db['groups'][7]['members'] === [] && $db['dnsTemplates']['example']['targets'] === ['g:7']
			&& !isset($db['dnsClaims']['example'][$nodeId]), 'Removal left an invalid target.');
	});
	echo "Scoped Fleet invitations, one-use challenge, binding, approval, custody, retry, dashboard and burn threshold passed.\n";
} finally {
	$files=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink()?rmdir($file->getPathname()):unlink($file->getPathname());
	rmdir($dir);
}
