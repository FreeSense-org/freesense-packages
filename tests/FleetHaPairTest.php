<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\ControllerVault;
use FreeSense\Packages\Fleet\HaPairPage;
use FreeSense\Validation\InvalidField;
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function(string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
$now = time();
$node = static fn(string $id, array $roles): array => ['node'=>$id,'label'=>$id,'fingerprint'=>hash('sha256',$id),
	'lastPoll'=>$now,'lastSeen'=>$now,'observation'=>['health'=>['at'=>$now,'carp'=>$roles]]];
$a = '7@192.0.2.250';
$b = '9@192.0.2.249';
$first = $node('first',[$a=>'MASTER',$b=>'BACKUP']);
$second = $node('second',[$a=>'BACKUP',$b=>'MASTER']);
$compare = static fn(array $left,array $right): string => HaPairPage::compare($left,$right,$now)['status'];
foreach ([[$first,$second,'Healthy'],[$first,$first,'Dual masters'],[$node('first',[$a=>'INIT']),$node('second',[$a=>'BACKUP']),'No master'],
	[$first,$node('second',[$a=>'BACKUP']),'Address mismatch'],[$node('first',[]),$node('second',[]),'No CARP configured'],
	[$node('first',[$a=>'disabled']),$node('second',[$a=>'MASTER']),'Standby unavailable'],
	[$node('first',[$a=>'missing']),$node('second',[$a=>'MASTER']),'Missing binding'],
	[$first,['lastPoll'=>$now-301]+$second,'Unknown'],
	[$first,['observation'=>['health'=>['at'=>$now-301,'carp'=>[$a=>'MASTER']]]]+$second,'Unknown']] as [$left,$right,$expected]) {
	if ($compare($left,$right) !== $expected) throw new RuntimeException('Unexpected pair status: '.$expected);
}
$dir = sys_get_temp_dir().'/fs-ha-pair-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$vault = new ControllerVault($dir);
	$vault->transaction(static function(array &$db) use ($first,$second): void { $db['nodes'] = ['first'=>$first,'second'=>$second]; });
	$page = new HaPairPage($vault);
	$doc = new DOMDocument();
	$fields = ['revision'=>$page->values()['revision'],'left'=>'first','right'=>'second'];
	try { $page->execute('pair',['right'=>'first']+$fields,$doc); throw new LogicException('Paired a member with itself.'); } catch (InvalidField) {}
	$page->execute('pair',$fields,$doc);
	$view = $page->values();
	if ($view['pairs'][0]['status'] !== 'Healthy' || get_object_vars($view['available']) !== []) throw new RuntimeException('Pair projection failed.');
	try { $page->execute('pair',$fields,$doc); throw new LogicException('Stale pair replay.'); } catch (DomainException) {}
	try { $page->execute('pair',['revision'=>$view['revision']]+$fields,$doc); throw new LogicException('Duplicate membership.'); } catch (InvalidField) {}
	$page->execute('unpair',['revision'=>$view['revision'],'id'=>$view['pairs'][0]['id']],$doc);
	if ($page->values()['pairs'] !== []) throw new RuntimeException('Pair removal failed.');
	echo "Fleet HA pairing, authenticated member freshness, address mismatch, dual masters and missing runtime bindings passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
