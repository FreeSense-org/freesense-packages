<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\Packages\Fleet\{BackupArchive,ControllerVault};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function archiveCheck(bool $ok,string $why): void {
	if (!$ok) throw new RuntimeException($why);
}
function blockedArchive(Closure $operation): void {
	try { $operation(); } catch (DomainException) { return; }
	throw new RuntimeException('An invalid archive action was accepted.');
}
$dir = sys_get_temp_dir().'/fs-archive-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$config = $dir.'/config';
	$vault = new ControllerVault($config);
	$node = 'node-0123456789abcdef';
	$vault->transaction(static function(array &$db) use ($node): void {
		$db['identity']=['prefix'=>'fd00112233445566'];
		$db['nodes'][$node]=['label'=>'Office','node'=>$node,'role'=>'managed','fingerprint'=>str_repeat('1',64),'callback'=>'fake-private','host'=>16];
		$db['nodes']['monitor']=['label'=>'Monitor','role'=>'monitor'];
	});
	$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>branch</hostname><test>synthetic-private</test></system></freesense>');
	MonitorAccess::install($doc,['node'=>$node,'controller'=>'https://controller.test','role'=>'managed','transport'=>'direct'],'0123456789ab',str_repeat('a',64));
	$xml = $doc->saveXML();
	$status=200;
	$replyNode=$node;
	$archive=new BackupArchive($vault,$config,static function() use (&$status,&$xml,&$replyNode): array {
		$values=['node'=>$replyNode,'format'=>'2.0','bytes'=>strlen($xml),'content'=>base64_encode($xml),'sha256'=>hash('sha256',$xml)];
		return [$status,(object)['data'=>(object)['values'=>(object)$values]]];
	});
	blockedArchive(fn()=>$archive->collect('monitor'));
	archiveCheck($archive->collect($node)['result']==='Collected','Missing capture.');
	$first=$archive->view()['archives'][0]['filename'];
	$registration = FreeSense\Http\Packages\PackageRegistration::installed(dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local')['fleet-backups'];
	$secret = str_repeat('T',43);
	foreach ([['page-system-fleet-backups','',false],['page-all','packages.fleet-backups:read',false],['page-all','',true]] as [$grant,$scope,$full]) {
		$document = ConfigurationDocument::parse('<freesense format="2.0"><system><user><name>operator</name><uid>2000</uid><scope>user</scope><priv>page-system-restapi-keys</priv><priv>page-system-fleet-backups</priv><priv>'.$grant.'</priv></user></system><restapi><enable/><apitoken><id>000000000001</id><username>operator</username><hash>'.hash('sha256',$secret).'</hash><scopes>'.$scope.'</scopes></apitoken></restapi></freesense>');
		$identity = FreeSense\Auth\ApiIdentity::authenticate($document,'Bearer fsk_000000000001_'.$secret,time());
		archiveCheck($identity !== null && $registration->allowed($identity),'Metadata authorization is incorrect.');
		archiveCheck(isset($registration->downloads($document,$identity)['download']) === $full,'Sensitive download advertised incorrectly.');
		if (!$full) {
			foreach ([['preview'=>$first,'node'=>$node],['node'=>$node],['preview'=>$first]] as $query) {
				try { $registration->values($query,$document,$identity); throw new LogicException('Delegated restore preview was allowed.'); }
				catch (FreeSense\Http\FormError $error) { archiveCheck($error->status===403,'Restore preview must fail closed.'); }
			}
			try {
				$registration->values(['first'=>$first],$document,$identity);
				throw new LogicException('Delegated privileged comparison was allowed.');
			} catch (FreeSense\Http\FormError $error) { archiveCheck($error->status===403,'Privileged comparison must fail closed.'); }
		}
		if (!$full) archiveCheck($registration->readFile($document,$identity,'filename='.$first)->packet()['status'] === 403,'Delegated access to raw configuration.');
	}
	$attachment=$archive->download($first);
	$stream=fopen('php://memory','w+b');$attachment->copyTo($stream);rewind($stream);
	archiveCheck(stream_get_contents($stream)===$xml,'The download is not the original System restore artifact.');fclose($stream);
	archiveCheck(!str_contains(file_get_contents(glob($vault->directory.'/backup-*.bin')[0]),'synthetic-private')
		&& !str_contains(json_encode($archive->view()),'synthetic-private'),'Unsealed backup content.');
	archiveCheck($archive->collect($node)['result']==='Unchanged' && count($archive->view()['archives'])===1,'Duplicated a capture.');
	$status=403; archiveCheck($archive->collect($node)['result']==='Refused','Refusal lost.');
	$status=200;$replyNode='node-0000000000000000';
	archiveCheck($archive->collect($node)['result']==='Unavailable','Wrong node accepted.');
	$replyNode=$node;
	$rev=$archive->view()['revision'];
	$archive->change('pin',['revision'=>$rev,'filename'=>$first]);
	blockedArchive(fn()=>$archive->change('delete',['revision'=>$rev,'filename'=>$first]));
	$xml=str_replace('synthetic-private','new-private',$xml);
	archiveCheck($archive->collect($node)['result']==='Collected','Changed capture missing.');
	$beforePreview=$archive->view();
	$preview=$archive->restorePreview($first,$node);
	archiveCheck($preview['node']===$node && $preview['changes']===[['area'=>'Other system settings','change'=>'Changed']]
		&& $archive->view()===$beforePreview && !str_contains(json_encode($preview),'private'),'Restore preview leaked data or changed archive state.');
	blockedArchive(fn() => $archive->restorePreview($first,'monitor'));
	$status=403;
	blockedArchive(fn() => $archive->restorePreview($first,$node));
	$status=200;
	$same=$xml;
	$xml=str_replace('>0123456789ab<','>0123456789ac<',$xml);
	blockedArchive(fn() => $archive->restorePreview($first,$node));
	$xml=$same;
	$vault->transaction(static function(array &$db) use ($node): void { $db['nodes'][$node]['fingerprint']=str_repeat('2',64); });
	blockedArchive(fn() => $archive->restorePreview($first,$node));
	$vault->transaction(static function(array &$db) use ($node): void { $db['nodes'][$node]['fingerprint']=str_repeat('1',64); });
	$changes=$archive->compare($first,$archive->view()['archives'][0]['filename']);
	archiveCheck($changes===['changes'=>[['area'=>'Other system settings','change'=>'Changed']]],'Private values or XML field names leaked into comparison.');
	$extra=FreeSense\Packages\Fleet\BackupComparison::changes($xml,str_replace('</system>','<dnsserver>192.0.2.3</dnsserver></system><private-customer-name>private</private-customer-name>',$xml));
	archiveCheck($extra===[['area'=>'DNS servers','change'=>'Added'],['area'=>'Other configuration','change'=>'Changed']],'Unknown XML sections must be redacted.');
	$archive->change('retention',['revision'=>$archive->view()['revision'],'last'=>1,'daily'=>0,'weekly'=>0,'monthly'=>0]);
	archiveCheck(count($archive->view()['archives'])===2,'Pinned backup was removed.');
	$archive->change('pin',['revision'=>$archive->view()['revision'],'filename'=>$first]);
	archiveCheck(count(glob($vault->directory.'/backup-*.bin'))===1 && $archive->download($first)===null,'Expired backup survived.');
	$new=$archive->view()['archives'][0]['filename'];
	blockedArchive(fn()=>$archive->change('delete',['revision'=>$archive->view()['revision'],'filename'=>$new]));
	archiveCheck($archive->download('../database.bin')===null,'Unsafe filename accepted.');
	$blob = glob($vault->directory.'/backup-*.bin')[0];
	$cipher = file_get_contents($blob);
	$cipher[25] = chr(ord($cipher[25]) ^ 1);
	FreeSense\Config\PrivateFile::replace($blob,$cipher);
	try {
		$archive->download($new);
		throw new LogicException('A modified ciphertext was downloaded.');
	} catch (RuntimeException) {}
	archiveCheck($archive->collect($node)['result']==='Collected' && $archive->view()['archives'][0]['filename'] !== $new,
		'A missing or damaged capture was incorrectly treated as unchanged.');
	$rows=[];
	foreach (['2026-03-01','2026-05-04','2026-05-28','2026-05-29','2026-05-30','2026-05-31'] as $date) $rows[$date]=['time'=>strtotime($date.' UTC'),'node'=>'a','pinned'=>false];
	$fields=['name'=>'Branches','targets'=>['n:'.$node],'last'=>2,'daily'=>0,'weekly'=>0,'monthly'=>0];
	$archive->change('saveSet',$fields+['revision'=>$archive->view()['revision']]);
	$set=$archive->view()['sets'][0];
	archiveCheck($set['policy']['last']===2 && $set['targets']===['n:'.$node],'Backup set did not round-trip.');
	$fixture=['nodes'=>['a'=>['role'=>'managed']],'backupPolicy'=>['last'=>1,'daily'=>0,'weekly'=>0,'monthly'=>0],
		'backupSets'=>[['targets'=>['all'],'policy'=>['last'=>2,'daily'=>0,'weekly'=>0,'monthly'=>0]],
			['targets'=>['n:a'],'policy'=>['last'=>1,'daily'=>0,'weekly'=>0,'monthly'=>3]]]];
	$union=FreeSense\Packages\Fleet\BackupSets::prune($fixture,$rows,strtotime('2026-05-31 UTC'));
	archiveCheck(array_keys($union)===['2026-03-01','2026-05-30','2026-05-31'],'Overlapping sets must preserve the union.');
	unset($fixture['nodes']['a']);
	$fixture['backupSets']=[];
	archiveCheck(FreeSense\Packages\Fleet\BackupSets::prune($fixture,$rows,time())===$rows,'Retention silently removed a retired firewall backup.');
	$archive->change('deleteSet',['set'=>$set['id'],'revision'=>$archive->view()['revision']]);
	archiveCheck(!$archive->view()['sets'],'Backup set did not delete.');
	$kept=BackupArchive::retained($rows,['last'=>1,'daily'=>2,'weekly'=>1,'monthly'=>3],strtotime('2026-05-31 UTC'));
	archiveCheck(array_keys($kept)===['2026-03-01','2026-05-30','2026-05-31'],'Calendar bucket boundaries incorrect.');
	echo "Fleet backup archive consent rejection, byte-exact download, deduplication, encrypted storage, pins, retention and stale writes passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
