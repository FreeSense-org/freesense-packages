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
$dir = sys_get_temp_dir().'/fs-factory-batch-'.bin2hex(random_bytes(6));
mkdir($dir.'/config',0700,true);
try {
	$store = new ConfigurationStore($dir.'/config'); $store->initialize();
	$doc = new DOMDocument(); $doc->loadXML('<freesense format="2.0"><system/><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	ControllerEndpoint::save($doc,ControllerEndpoint::revision($doc),true,'192.0.2.2,192.0.2.3',8443);
	$store->save($doc->saveXML());
	$ep = ControllerEndpoint::read($doc);
	$vault = new ControllerVault($store->directory);
	$page = new \FreeSense\Packages\Fleet\FactoryPage($store);
	$fields = ['revision'=>$page->values()['revision'],'batch'=>'Branches','role'=>'managed','mode'=>'attended','hours'=>24,
		'devices'=>str_replace("\n","\r\n",file_get_contents(__DIR__.'/fixtures/fleet-factory-devices.csv'))];
	$preview = $page->execute('previewBatch',$fields,$doc);
	enforce(count($preview['rows'])===2 && $preview['rows'][0]['label']==='Oslo, East' && $preview['rows'][1]['peer']==='192.0.2.3','Peer-specific CSV preview failed.');
	enforce($page->values()['exports']===[] && !is_file($vault->directory.'/master.key'),'Preview created credentials.');
	foreach ([['mode'=>'automatic'],['role'=>'monitor','mode'=>'automatic','devices'=>"label,peer,serial,instance\nA,192.0.2.2,,"],
		['devices'=>"label,peer,serial,instance\nA,192.0.2.2,s1,\nB,192.0.2.3,s1,"],['devices'=>"label,peer,serial,instance\nA,192.0.2.2,s,\na,192.0.2.3,x,"],
		['devices'=>"label,peer,serial,instance\nA,192.0.2.2,s,\nB,192.0.2.99,x,"],['devices'=>"label,peer,serial,instance\nA,192.0.2.2,s,\n\"Bad,192.0.2.3,s2,"]] as $bad) {
		try { $page->execute('previewBatch',$bad+$fields,$doc); throw new LogicException('Invalid batch accepted.'); } catch (\FreeSense\Validation\InvalidField) {}
	}
	$confirmed = ['review'=>$preview['review']]+$fields;
	try { $page->execute('createBatch',['batch'=>'changed']+$confirmed,$doc); throw new LogicException('Changed batch was issued.'); } catch (DomainException) {}
	enforce($page->execute('createBatch',$confirmed,$doc)['created']===2,'Reviewed batch failed.');
	try { $page->execute('createBatch',$confirmed,$doc); throw new LogicException('Batch replay issued more credentials.'); } catch (DomainException) {}
	$rows = $page->values()['exports'];
	enforce(count($rows)===2 && array_column($rows,'batch')===['Branches','Branches'] && array_column($rows,'peer')===['192.0.2.2','192.0.2.3'],'Batch listing or peer binding changed.');
	foreach ($rows as $row) {
		$file = $page->download($row['reference'].'-fleet-join.conf');
		enforce($row['role']==='managed' && $file !== null,'Missing individual managed seed.');
		$stream = fopen('php://memory','w+b');
		$file->copyTo($stream); rewind($stream);
		$seed = FactorySeed::parse(stream_get_contents($stream),time()); fclose($stream);
		$seed->withInvitation(static function(string $id,string $bearer,array $record) use ($seed,$row,$vault,$ep): void {
			enforce($record['role']==='managed' && !isset($record['auto_join']) && !isset($record['key']),'Batch seed broadened automatic enrollment or disclosed the operator code.');
			$server = new EnrollmentServer($vault,$ep,$seed->fingerprint);
			$other = $row['peer']==='192.0.2.2' ? '192.0.2.3' : '192.0.2.2';
			foreach ([$other=>401,$row['peer']=>200] as $source=>$expected) {
				enforce($server->handle('POST','/fleet/join/begin','Bearer '.$bearer,['token_id'=>$id],$source,time())[0]===$expected,'Factory batch invitation ignored its approved device address.');
			}
		});
	}
	// Fail the encrypted vault commit after both private export directories have been staged.
	$vault->transaction(static function(array &$db): void { $db['padding']=str_repeat('x',2097152-400-strlen(json_encode($db))); });
	$again=['revision'=>$page->values()['revision'],'batch'=>'Second run']+$fields;
	$review=$page->execute('previewBatch',$again,$doc);
	try { $page->execute('createBatch',['review'=>$review['review']]+$again,$doc); throw new LogicException('Expected inventory commit failure.'); }
	catch (RuntimeException $error) { enforce(str_contains($error->getMessage(),'storage limit'),'Unexpected failure testing atomicity.'); }
	enforce(count($page->values()['exports'])===2 && count(glob($vault->directory.'/web-factory-*',GLOB_ONLYDIR))===2,'Failed batch left active credentials or orphan files.');
	$vault->transaction(static function(array &$db):void { unset($db['padding']); });
	$first=$page->values()['batches'][0];
	$again=['revision'=>$page->values()['revision']]+$fields;
	$review=$page->execute('previewBatch',$again,$doc);
	$page->execute('createBatch',['review'=>$review['review']]+$again,$doc);
	enforce(count($page->values()['batches'])===2,'Separate runs with the same name were combined.');
	$vault->transaction(static function(array &$db) use ($rows):void {
		foreach ($db['invitations'] as &$invite) if ($invite['ref']===$rows[0]['reference']) $invite['state']='used';
	});
	try { $page->execute('withdrawBatch',$first,$doc); throw new LogicException('Stale batch withdrawal succeeded.'); } catch (DomainException) {}
	$current=$page->values()['batches'][0];
	enforce($current['count']===1 && $page->execute('withdrawBatch',$current,$doc)===['withdrawn'=>1],'Withdrawal failed.');
	enforce(count($page->values()['exports'])===2 && count($page->values()['batches'])===1
		&& $page->download($rows[1]['reference'].'-user-data')===null && count(glob($vault->directory.'/web-factory-*',GLOB_ONLYDIR))===2,
		'Withdrawal touched another batch or retained its own private media.');
	try { $page->execute('withdrawBatch',$current,$doc); throw new LogicException('Withdrawal replay succeeded.'); } catch (DomainException) {}
	echo "Factory batch CSV review, node roles and peers, replay protection and all-or-nothing publication passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
