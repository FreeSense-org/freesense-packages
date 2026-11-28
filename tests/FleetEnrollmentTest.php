<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\PairedStatusKey;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Packages\Fleet\EnrollmentReply;
use FreeSense\Packages\Fleet\JoinProof;
use FreeSense\Packages\Fleet\MonitorAccess;
use FreeSense\Packages\Fleet\NodeFiles;
use FreeSense\Packages\Fleet\Status;

require dirname(__DIR__,2) . '/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $class): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($class, $prefix)) require dirname(__DIR__) . '/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'
		. substr($class,strlen($prefix)) . '.php';
});

function fleetCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function fleetRefuses(Closure $operation): void {
	try { $operation(); } catch (RuntimeException|InvalidArgumentException) { return; }
	throw new RuntimeException('Fleet must reject this fixture.');
}

$dir = sys_get_temp_dir() . '/fs-fleet-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
mkdir($dir.'/conf',0700);
mkdir($dir.'/fleet',0700);
putenv('FREESENSE_CONFIG_DIR='.$dir.'/conf');
$store = new ConfigurationStore($dir.'/conf');
$store->initialize();
$files = new NodeFiles($store->directory);
$status = new Status($store);
try {
	$id = bin2hex(random_bytes(6));
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$hash = hash('sha256',$secret);
	$auth = 'Bearer fsk_'.$id.'_'.$secret;
	$link = 'https://fleet.invalid/fleet/join#' . bin2hex(random_bytes(6)) . '.' . $secret . '.' . bin2hex(random_bytes(32)) . '.d';
	$data = str_repeat('Q',19);
	$key = 'FLT-' . $data . '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[ord(hash('sha256',$data,true)[0])>>3];
	$record = ['version'=>1,'mode'=>'attended','link'=>$link];
	$seed = FactorySeed::parse(json_encode($record),time());
	$good = JoinProof::material($seed,$record,$key);
	fleetCheck(hash_equals($good,hash_hkdf('sha256',$data,32,'FreeSense-Fleet-Node-Join-v1',hex2bin($seed->fingerprint))),
		'Proof material must bind the Factory leaf and separate key.');
	fleetRefuses(fn()=>JoinProof::material($seed,$record,$key.'X'));
	fleetRefuses(fn()=>FactorySeed::parse(json_encode($record+['expires'=>time()-5]),time()));
	fleetRefuses(fn()=>FactorySeed::parse(str_replace('"version":1','"version":1,"version":1',json_encode($record)),time()));
	fleetRefuses(fn()=>FactorySeed::parse(str_replace('fleet.invalid','fleet.invalid:65536',json_encode($record)),time()));
	fleetCheck($status->values()===['state'=>'not enrolled'],'Missing package state must read as not enrolled.');
	PrivateFile::replace($files->seed,json_encode($record));
	fleetCheck($status->values()===['state'=>'seed ready','mode'=>'attended','transport'=>'direct','controller'=>'https://fleet.invalid'],
		'A seed must expose only public mode, transport and controller.');
	$files->write(['version'=>1,'stage'=>'awaiting approval','code'=>'000000','id'=>$id,'eid'=>'e-'.bin2hex(random_bytes(10)),
		'digest'=>hash('sha256','fixture'),'fingerprint'=>bin2hex(random_bytes(32)),'started'=>time(),'key'=>base64_encode(random_bytes(32)),
		'controller_key'=>base64_encode(random_bytes(32)),'material'=>base64_encode($good),'lan'=>'192.0.2.1']);
	fleetCheck($status->values()===['state'=>'awaiting approval','code'=>'000000'],'Pending status shows only the comparison number, no secrets.');
	fleetRefuses(fn()=>$files->finish(str_repeat('0',64)));
	fleetCheck($files->read($files->pending)!==null,'A changed seed must preserve the pending transaction.');
	$files->finish(hash('sha256',$files->read($files->seed)));
	PrivateFile::replace($files->seed,json_encode($record));
	chmod($files->seed,0644);clearstatcache();
	fleetCheck($status->values()===['state'=>'needs attention'],'A public seed must be refused.');
	chmod($files->seed,0600);clearstatcache();
	link($files->seed,$dir.'/alias');clearstatcache();
	fleetRefuses(fn()=>$files->read($files->seed));unlink($dir.'/alias');$files->remove($files->seed);

	$public = ['node'=>'node-'.bin2hex(random_bytes(8)),'controller'=>'https://fleet.invalid','role'=>'monitor','transport'=>'direct'];
	foreach (['<system><user><name>fleet-controller</name></user></system>','<restapi><apitoken><username>other</username></apitoken></restapi>',
		'<restapi/><restapi/>','<fleet/>'] as $collision) {
		$doc = new DOMDocument();$doc->loadXML('<freesense format="2.0">'.$collision.'</freesense>');
		$before = $doc->saveXML();fleetRefuses(fn()=>MonitorAccess::install($doc,$public,$id,$hash));
		fleetCheck($before===$doc->saveXML(),'Existing authority must survive a collision.');
	}
	$physical = bin2hex(random_bytes(6));$expires=time()+900;
	$store->editDocument(fn($doc)=>PairedStatusKey::issue($doc,$physical,bin2hex(random_bytes(32)),$expires,true));
	$store->editDocument(fn($doc)=>MonitorAccess::install($doc,$public,$id,$hash));
	$reverse = $store->document();
	MonitorAccess::retire($reverse,$id,$hash);
	fleetCheck(PairedStatusKey::present($reverse,$physical,$expires),'Fleet leave must preserve independently paired status.');
	PairedStatusKey::retire($reverse,$physical,true);
	fleetCheck(!(new DOMXPath($reverse))->evaluate('boolean(/freesense/restapi/enable)'), 'The last managed owner must retire temporary API enablement.');
	$store->editDocument(fn($doc)=>PairedStatusKey::retire($doc,$physical,true));
	fleetCheck(ApiIdentity::authenticate($store->document(),$auth,time())===null,'XML alone cannot activate a Fleet credential.');
	$identity = ['version'=>1,'key_id'=>$id,'verifier'=>$hash,'local_private_key'=>base64_encode(random_bytes(32)),
		'local_fingerprint'=>bin2hex(random_bytes(32)),'controller_fingerprint'=>bin2hex(random_bytes(32)),
		'membership'=>['node'=>$public['node'],'controller_key'=>base64_encode(random_bytes(32))]];
	PrivateFile::replace($files->directory.'/identity.json',json_encode($identity));
	$who = ApiIdentity::authenticate($store->document(),$auth,time());
	fleetCheck($who?->allows(ApiPermission::Interfaces) && !$who->allows(ApiPermission::EditRules),'Physical unpair must preserve an independent monitor-only key.');
	fleetCheck(!$who->allowsPackage('packages.fleet','page-system-fleet-controller',true),'Fleet monitor must lack controller permissions.');
	$doc = $store->document();
	(new DOMXPath($doc))->query('/freesense/system/user[name="fleet-controller"]')->item(0)->appendChild($doc->createElement('priv','api-firewall-write'));
	fleetCheck(ApiIdentity::authenticate($doc,$auth,time())===null,'Changed owner grants must refuse the marked credential.');
	PrivateFile::replace($files->directory.'/identity.json',json_encode($identity+['retiring'=>true]));
	fleetCheck(ApiIdentity::resume($store->document(),$who->credentialBinding(),time())===null,'Interrupted leave must invalidate even an established subscription.');
	$publicKey = base64_encode(random_bytes(32));
	fleetRefuses(fn()=>EnrollmentReply::verify(['role'=>'managed'], $publicKey));
	echo "Factory validation, private handoff, scoped monitor registration, coexistence and retirement passed.\n";
} finally {
	$entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $entry) $entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	rmdir($dir);
}
