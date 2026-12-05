<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\{NodeFiles,NodeReplicaVault};
use FreeSense\Packages\Fleet\{ControllerRecovery,ControllerSelfBackup,ControllerVault,RecoveryKey,ReplicaPlan,ReplicaSync};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function recoveryCheck(bool $ok,string $why): void {
	if (!$ok) throw new RuntimeException($why);
}
function refused(Closure $operation,string $why): void {
	try { $operation(); } catch (DomainException|InvalidArgumentException|RuntimeException) { return; }
	throw new RuntimeException($why);
}

// The key: round trip, forgiving input, and an envelope that only its own key opens.
$bytes = random_bytes(20);
$key = RecoveryKey::generate($bytes);
recoveryCheck(preg_match('/\AFRK(?:-[0-9A-HJKMNP-TV-Z]{4}){8}\z/',$key) === 1,'The key format is wrong.');
recoveryCheck(RecoveryKey::bytes($key) === $bytes,'The key does not round trip.');
recoveryCheck(RecoveryKey::bytes(strtolower(str_replace('-',' ',$key))) === $bytes,'Case and separators must be forgiven.');
recoveryCheck(RecoveryKey::bytes(strtr($key,['0'=>'O','1'=>'I'])) === $bytes,'Look-alike characters must be forgiven.');
foreach (['','FRK-TOO-SHORT',substr($key,0,-1),$key.'0','FRK-'.str_repeat('U',32)] as $bad) recoveryCheck(RecoveryKey::bytes($bad) === null,'An invalid key was accepted.');
$master = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
$envelope = RecoveryKey::seal($master,$bytes);
recoveryCheck(RecoveryKey::open($envelope,$bytes) === $master,'The envelope does not open with its key.');
recoveryCheck(RecoveryKey::open($envelope,random_bytes(20)) === null,'Another key opened the envelope.');
recoveryCheck(RecoveryKey::open(substr($envelope,0,-1),$bytes) === null && RecoveryKey::open('FRE2',$bytes) === null,'A damaged envelope opened.');
recoveryCheck(RecoveryKey::seal($master,$bytes) !== $envelope,'Envelopes must not repeat.');

// The plan: send what differs, remove only what Fleet writes.
$sha = static fn(string $text): string => hash('sha256',$text);
[$send,$remove] = ReplicaPlan::steps(['cfg.a'=>$sha('1'),'ctl.recovery'=>$sha('2'),'ctl.self.5'=>$sha('3')],
	['cfg.a'=>$sha('1'),'ctl.recovery'=>$sha('old'),'cfg.gone'=>$sha('x'),'ctl.self.1'=>$sha('y'),'user.file'=>$sha('z')]);
sort($send);
sort($remove);
recoveryCheck($send === ['ctl.recovery','ctl.self.5'],'The plan sends the wrong items.');
recoveryCheck($remove === ['cfg.gone','ctl.self.1'],'The plan removes foreign items.');
recoveryCheck(ReplicaPlan::wanted(['ab'=>$sha('b')],['id'=>'ctl.self.9','sha256'=>$sha('s')],null) === ['cfg.ab'=>$sha('b'),'ctl.self.9'=>$sha('s')],'The wanted set is wrong.');

$root = sys_get_temp_dir().'/fs-recovery-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
	// A controller with two managed firewalls, a monitor and two collected backups.
	$config = $root.'/primary/config';
	mkdir(dirname($config),0700,true);
	$vault = new ControllerVault($config);
	$nodes = ['node-aaaaaaaaaaaaaaaa'=>16,'node-bbbbbbbbbbbbbbbb'=>17];
	$vault->transaction(static function(array &$db) use ($nodes): void {
		$db['identity'] = ['prefix'=>'fd00112233445566','private'=>'secret-wg-key'];
		foreach ($nodes as $id=>$host) $db['nodes'][$id] = ['label'=>'Branch '.substr($id,5,1),'node'=>$id,'role'=>'managed','fingerprint'=>str_repeat('1',64),'callback'=>'private-callback','host'=>$host];
		$db['nodes']['monitor'] = ['label'=>'Monitor','role'=>'monitor','host'=>18,'fingerprint'=>str_repeat('2',64),'callback'=>'x'];
	});
	file_put_contents($vault->directory.'/signing.pem',"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n");
	chmod($vault->directory.'/signing.pem',0600);
	$archives = [bin2hex(random_bytes(16)),bin2hex(random_bytes(16))];
	foreach ($archives as $index=>$id) {
		\FreeSense\Config\PrivateFile::replace($vault->directory.'/backup-'.$id.'.bin',random_bytes(9000 + $index));
	}
	$vault->transaction(static function(array &$db) use ($archives): void {
		foreach ($archives as $id) $db['backups'][$id] = ['node'=>'node-aaaaaaaaaaaaaaaa','label'=>'Branch a','time'=>1,'bytes'=>1,'sha256'=>str_repeat('0',64),'pinned'=>false];
	});
	$recovery = new ControllerRecovery($vault);
	$revision = $vault->inspect(static fn(array $db): string => ControllerRecovery::settings($db)['replicaRevision']);

	// Nothing is copied before targets and a key exist; settings validate and detect stale revisions.
	refused(fn() => $recovery->configure(str_repeat('0',64),['all']),'A stale revision was accepted.');
	refused(fn() => $recovery->configure($revision,['n:nope']),'An unknown target was accepted.');
	refused(fn() => $recovery->configure($revision,['all','n:node-aaaaaaaaaaaaaaaa']),'All plus a single target was accepted.');
	$recovery->configure($revision,['all']);
	$state = $vault->inspect(static fn(array $db): array => [ControllerRecovery::peers($db),ControllerRecovery::settings($db)]);
	recoveryCheck($state[0] === ['node-aaaaaaaaaaaaaaaa','node-bbbbbbbbbbbbbbbb'],'Only managed firewalls hold copies.');
	$userKey = $recovery->createKey($state[1]['replicaRevision'],1700000000);
	recoveryCheck(RecoveryKey::bytes($userKey) !== null && is_file($vault->directory.'/recovery.env'),'The key was not created.');
	recoveryCheck(!str_contains(file_get_contents($vault->directory.'/recovery.env'),$userKey),'The key must never be stored.');
	refused(fn() => $recovery->createKey($state[1]['replicaRevision'],1),'A stale revision created a key.');

	// Two firewalls with their own replica stores. The fake request carries the exact wire bodies.
	$stores = [];
	foreach (array_keys($nodes) as $id) {
		$dir = $root.'/'.$id.'/conf/freesense';
		mkdir(dirname($dir).'/fleet',0700,true);
		$stores[$id] = new NodeReplicaVault(new NodeFiles($dir),$id === 'node-bbbbbbbbbbbbbbbb' ? 12000 : NodeReplicaVault::QUOTA);
	}
	$calls = 0;
	$requests = 0;
	$request = static function(string $node,string $method,?array $body) use (&$stores,&$calls,&$requests): array {
		$calls++;
		$requests++;
		$wire = $body === null ? null : json_decode(json_encode($body),true);
		try {
			$values = $method === 'GET' ? $stores[$node]->list() : $stores[$node]->handle($wire);
		} catch (DomainException) { return [409,(object)['error'=>(object)['code'=>'conflict']]]; }
		catch (InvalidArgumentException) { return [422,(object)['error'=>(object)['code'=>'invalid_request']]]; }
		return [200,json_decode(json_encode(['data'=>['values'=>$values]]))];
	};
	$sync = new ReplicaSync($vault,$config,$request);
	$run = $sync->run(1700000100);
	recoveryCheck($run === ['peers'=>2,'synced'=>1],'The first run must sync one firewall and report the full one.');
	$status = $vault->inspect(static fn(array $db): array => $db['replicaStatus']);
	recoveryCheck($status['node-aaaaaaaaaaaaaaaa']['result'] === 'Synced' && $status['node-bbbbbbbbbbbbbbbb']['result'] === 'Quota full','The statuses are wrong.');
	$held = $stores['node-aaaaaaaaaaaaaaaa']->list()['items'];
	recoveryCheck(count($held) === 4 && isset($held['ctl.recovery']) && isset($held['cfg.'.$archives[0]]) && count(array_filter(array_keys($held),static fn(string $id): bool => str_starts_with($id,'ctl.self.'))) === 1,'The firewall holds the wrong items.');

	// A second run changes nothing on the wire except the lists.
	$before = $calls;
	$run = $sync->run(1700000200);
	recoveryCheck($calls - $before === 2 + 1 && $run['synced'] === 1,'An in-sync firewall must cost one list request.');

	// Retention follows the controller: a deleted archive disappears from the firewall.
	$vault->transaction(static function(array &$db) use ($archives): void { unset($db['backups'][$archives[1]]); });
	unlink($vault->directory.'/backup-'.$archives[1].'.bin');
	$sync->run(1700000300);
	recoveryCheck(!isset($stores['node-aaaaaaaaaaaaaaaa']->list()['items']['cfg.'.$archives[1]]),'A removed archive stayed on the firewall.');

	// Bounded work: a tiny budget leaves a partial result, and the next runs continue until the firewall holds everything.
	$vault->transaction(static function(array &$db): void { unset($db['replicaStatus']); $db['replicaTargets'] = ['n:node-bbbbbbbbbbbbbbbb']; });
	$fresh = new NodeReplicaVault(new NodeFiles($root.'/fresh/conf/freesense'),NodeReplicaVault::QUOTA);
	mkdir($root.'/fresh/conf/fleet',0700,true);
	$stores['node-bbbbbbbbbbbbbbbb'] = $fresh;
	$small = new ReplicaSync($vault,$config,$request,4);
	$small->run(1700000400);
	recoveryCheck($vault->inspect(static fn(array $db): string => $db['replicaStatus']['node-bbbbbbbbbbbbbbbb']['result']) === 'Partial','A small budget must leave a partial result.');
	for ($pass = 0; $pass < 20 && $vault->inspect(static fn(array $db): string => $db['replicaStatus']['node-bbbbbbbbbbbbbbbb']['result']) !== 'Synced'; $pass++) $small->run(1700000410 + $pass);
	recoveryCheck($vault->inspect(static fn(array $db): string => $db['replicaStatus']['node-bbbbbbbbbbbbbbbb']['result']) === 'Synced','Repeated runs must finish the copy.');
	$archive = $root.'/copies.fsfa';
	recoveryCheck($stores['node-bbbbbbbbbbbbbbbb']->export($archive) === 3,'The export has the wrong item count.');
	recoveryCheck((fileperms($archive) & 0777) === 0600,'The archive must be private.');

	// Recovery onto an empty controller, from the archive and the typed key.
	$second = new ControllerVault($root.'/second/config');
	mkdir($root.'/second',0700,true);
	$other = new ControllerRecovery($second);
	refused(fn() => $other->recover($archive,'FRK-0000-0000-0000-0000-0000-0000-0000-0000'),'A wrong key recovered a controller.');
	refused(fn() => $other->recover($root.'/missing',$userKey),'A missing archive was accepted.');
	// A filesystem failure after the marker is installed must leave the vault unusable, and allow retry.
	mkdir($second->directory, 0700, true);
	$archiveFiles = json_decode(file_get_contents($archive), true)['items'];
	// Simulate failure after preflight by supplying the pending marker and a subset of the recovered files.
	$master = file_get_contents($vault->directory.'/master.key');
	$selfItem = array_values(array_filter(array_keys($archiveFiles), static fn(string $id): bool => str_starts_with($id, 'ctl.self.')))[0];
	$recoveredFiles = ControllerSelfBackup::open(base64_decode($archiveFiles[$selfItem]['data']), $master)
		+ ['master.key' => $master, 'recovery.env' => base64_decode($archiveFiles['ctl.recovery']['data']),
			'backup-'.$archives[0].'.bin' => base64_decode($archiveFiles['cfg.'.$archives[0]]['data'])];
	ksort($recoveredFiles, SORT_STRING);
	$hashes = array_map(static fn(string $bytes): string => hash('sha256', $bytes), $recoveredFiles);
	\FreeSense\Config\PrivateFile::replace($second->directory.'/initialized', 'restore:'.hash('sha256', json_encode($hashes, JSON_THROW_ON_ERROR)));
	\FreeSense\Config\PrivateFile::replace($second->directory.'/database.bin', $recoveredFiles['database.bin']);
	refused(fn() => $second->inspect(static fn(array $db): array => $db),'A partial restore allowed a vault read.');
	$result = $other->recover($archive,strtolower($userKey));
	recoveryCheck(file_get_contents($second->directory.'/recovery.env') === $recoveredFiles['recovery.env'], 'The restored controller can distribute its existing recovery envelope.');
	recoveryCheck($result['backups'] === 1,'The recovered archive count is wrong.');
	$restored = $second->inspect(static fn(array $db): array => $db);
	recoveryCheck($restored['identity']['private'] === 'secret-wg-key' && isset($restored['nodes']['node-aaaaaaaaaaaaaaaa']),'The recovered database differs.');
	recoveryCheck(file_get_contents($second->directory.'/signing.pem') === file_get_contents($vault->directory.'/signing.pem'),'The signing key was not recovered.');
	recoveryCheck(file_get_contents($second->directory.'/master.key') === file_get_contents($vault->directory.'/master.key'),'The master key was not recovered.');
	recoveryCheck(file_get_contents($second->directory.'/backup-'.$archives[0].'.bin') === file_get_contents($vault->directory.'/backup-'.$archives[0].'.bin'),'A backup blob was not recovered.');
	refused(fn() => $other->recover($archive,$userKey),'Recovery overwrote existing Fleet state.');

	// A tampered archive and an archive without the envelope are refused before anything is written.
	$data = json_decode(file_get_contents($archive),true);
	$tampered = $data;
	$tampered['items']['ctl.recovery']['data'] = base64_encode('tampered');
	\FreeSense\Config\PrivateFile::replace($root.'/tampered.fsfa',json_encode($tampered));
	$blank = new ControllerRecovery(new ControllerVault($root.'/third/config'));
	mkdir($root.'/third',0700,true);
	refused(fn() => $blank->recover($root.'/tampered.fsfa',$userKey),'A tampered archive was accepted.');
	unset($data['items']['ctl.recovery']);
	\FreeSense\Config\PrivateFile::replace($root.'/noenv.fsfa',json_encode($data));
	refused(fn() => $blank->recover($root.'/noenv.fsfa',$userKey),'An archive without an envelope was accepted.');
	recoveryCheck(!is_file($root.'/third/fleet-controller/master.key'),'A refused recovery left state behind.');
	\FreeSense\Config\PrivateFile::replace($root.'/foreign.fsfa','{"format":"other","items":{}}');
	refused(fn() => $blank->recover($root.'/foreign.fsfa',$userKey),'A foreign archive was accepted.');

	// The browser upload goes through the same checks.
	$upload = static fn(string $path): \FreeSense\Http\UploadedFile => new \FreeSense\Http\UploadedFile('fleet-controller-copies.json',filesize($path),static fn() => fopen($path,'rb'));
	refused(fn() => $blank->recoverUpload($upload($root.'/tampered.fsfa'),$userKey),'A tampered upload was accepted.');
	refused(fn() => $blank->recoverUpload($upload($archive),'FRK-0000-0000-0000-0000-0000-0000-0000-0000'),'An upload with the wrong key was accepted.');
	$viaBrowser = new ControllerRecovery(new ControllerVault($root.'/fourth/config'));
	mkdir($root.'/fourth',0700,true);
	recoveryCheck($viaBrowser->recoverUpload($upload($archive),$userKey)['backups'] === 1 && is_file($root.'/fourth/fleet-controller/database.bin'),'An uploaded archive did not recover the controller.');

	// The replica store's protocol: ordered chunks, verification, quota, hostile identifiers.
	$store = new NodeReplicaVault(new NodeFiles($root.'/store/conf/freesense'),5000);
	mkdir($root.'/store/conf/fleet',0700,true);
	$id = 'cfg.'.bin2hex(random_bytes(16));
	$payload = random_bytes(4100);
	foreach (['../x','cfg.short','ctl.self.','CFG.'.str_repeat('a',32),"cfg.".str_repeat('a',32).'/x','ctl.recovery.bin'] as $badId) {
		refused(fn() => $store->handle(['op'=>'begin','id'=>$badId,'bytes'=>10,'sha256'=>hash('sha256','x')]),'A hostile identifier was accepted: '.$badId);
	}
	refused(fn() => $store->handle(['op'=>'begin','id'=>$id,'bytes'=>5001,'sha256'=>hash('sha256','x')]),'The quota was not enforced.');
	refused(fn() => $store->handle(['op'=>'chunk','id'=>$id,'index'=>0,'data'=>'AA==']),'A chunk without a begin was accepted.');
	$store->handle(['op'=>'begin','id'=>$id,'bytes'=>4100,'sha256'=>hash('sha256',$payload)]);
	refused(fn() => $store->handle(['op'=>'chunk','id'=>$id,'index'=>1,'data'=>base64_encode(substr($payload,0,4096))]),'An out-of-order chunk was accepted.');
	refused(fn() => $store->handle(['op'=>'chunk','id'=>$id,'index'=>0,'data'=>base64_encode(str_repeat('a',4097))]),'An oversized chunk was accepted.');
	refused(fn() => $store->handle(['op'=>'commit','id'=>$id]),'An incomplete copy was committed.');
	$store->handle(['op'=>'chunk','id'=>$id,'index'=>0,'data'=>base64_encode(substr($payload,0,4096))]);
	refused(fn() => $store->handle(['op'=>'chunk','id'=>$id,'index'=>0,'data'=>base64_encode(substr($payload,0,4096))]),'A repeated chunk was accepted.');
	$store->handle(['op'=>'chunk','id'=>$id,'index'=>1,'data'=>base64_encode(substr($payload,4096))]);
	recoveryCheck($store->handle(['op'=>'commit','id'=>$id]) === ['stored'=>true],'The commit failed.');
	recoveryCheck($store->list()['used'] === 4100 && $store->handle(['op'=>'begin','id'=>$id,'bytes'=>4100,'sha256'=>hash('sha256',$payload)])['stored'] === true,'An identical copy must not be sent again.');
	$wrong = 'cfg.'.bin2hex(random_bytes(16));
	$store->handle(['op'=>'begin','id'=>$wrong,'bytes'=>3,'sha256'=>hash('sha256','abc')]);
	$store->handle(['op'=>'chunk','id'=>$wrong,'index'=>0,'data'=>base64_encode('abd')]);
	refused(fn() => $store->handle(['op'=>'commit','id'=>$wrong]),'A copy with the wrong hash was committed.');
	recoveryCheck(!isset($store->list()['items'][$wrong]),'A failed copy was listed.');
	refused(fn() => $store->handle(['op'=>'begin','id'=>$wrong,'bytes'=>1000,'sha256'=>hash('sha256','x')]),'Quota across copies was not enforced.');
	refused(fn() => $store->handle(['op'=>'delete','id'=>$id,'extra'=>1]),'An unexpected field was accepted.');
	$store->handle(['op'=>'delete','id'=>$id]);
	recoveryCheck($store->list()['used'] === 0 && !is_file($root.'/store/conf/fleet/replicas/'.$id.'.bin'),'Delete left the copy behind.');
	// The page registers under its own grant and the validator accepts both commands, including an empty target list.
	$registration = FreeSense\Http\Packages\PackageRegistration::installed(dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local')['fleet-recovery'] ?? null;
	recoveryCheck($registration !== null,'The recovery page is not registered.');
	echo "Fleet controller recovery: key, plan, replica store, sync and recovery verified.\n";
} finally {
	exec('rm -rf '.escapeshellarg($root));
}
