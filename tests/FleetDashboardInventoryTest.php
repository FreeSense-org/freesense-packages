<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\{ControllerDashboard,ControllerVault};
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function check(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
$dir=sys_get_temp_dir().'/fs-inventory-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$vault=new ControllerVault($dir.'/system');
	$now=time();
	$vault->transaction(static function(array &$db) use ($now): void {
		foreach ([
			['b','Branch 10','2.10',$now,$now],
			['a','branch 2','2.9',$now,$now-60],
			['d','Branch 1','1.0,1',$now-600,$now-600],
			['c','Pending','',null,null],
			['e','Service','2.10_1',$now,$now],
		] as [$id,$label,$version,$poll,$seen]) {
			$db['nodes'][$id]=['node'=>$id,'label'=>$label,'hostname'=>'host-'.$id,'joined'=>$now-900,
				'lastPoll'=>$poll,'lastSeen'=>$seen,'observation'=>['version'=>$version,'changePause'=>['active'=>$id==='e']]];
		}
		$db['groups'][1]=['id'=>1,'name'=>'Canary','members'=>['a','b']];
	});
	$page=new ControllerDashboard($vault);
	$ids=static fn(array $q):array=>array_column($page->queryValues($q)['nodes'],'node');
	check($page->values()['versions']===['1.0,1','2.10_1','2.10','2.9'],'Version choices lost pkg epoch or revision ordering.');
	check($ids([])===['a','d','e','c','b'],'Default attention priority ignored failures, stale status, pause or pending transport.');
	check($ids(['sort'=>'version'])===['d','e','b','a','c'],'Unreported and versioned firewalls are ordered incorrectly.');
	check($ids(['sort'=>'seen'])===['b','e','a','d','c'] && $ids(['sort'=>'name'])===['d','a','b','c','e'],'Last seen/name tie-breaking changed.');
	check($ids(['group'=>'Canary','q'=>'HOST-B','state'=>'online','version'=>'2.10','sort'=>'name'])===['b'] &&
		$ids(['state'=>'online','version'=>'2.9'])===[] && $ids(['version'=>'unknown'])===[],'Combined filters broadened a result.');
	check($ids(['state'=>'pending'])===['c'] && $ids(['q'=>'2.10','sort'=>'name'])===['b','e'],'Unobserved or text filter is incorrect.');
	check($page->queryValues(['view'=>'resources','node'=>'b','state'=>'pending'])===['samples'=>[]],'Inventory filters affected resource history.');
	echo "Fleet dashboard inventory passed.\n";
} finally {
	$entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $f) $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
	rmdir($dir);
}
