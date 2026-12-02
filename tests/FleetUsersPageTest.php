<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\UserPage;
use FreeSense\Packages\Fleet\ControllerKeys;
use FreeSense\Packages\Fleet\ControllerVault;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
$source = dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/';
foreach (['ControllerKeys','ControllerVault','ActivityLog','UserPage'] as $name) require $source.$name.'.php';
function usersCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
$dir = sys_get_temp_dir().'/fs-user-page-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$config = $dir.'/config';
	$vault = new ControllerVault($config);
	$id = 'node-'.bin2hex(random_bytes(8));
	$vault->transaction(static function(array &$db) use ($id): void {
		$db['identity']=['prefix'=>'fd00112233445566'];
		$row=['host'=>16,'fingerprint'=>bin2hex(random_bytes(32)),'callback'=>'private-callback','label'=>'Branch'];
		$db['nodes'][$id]=$row+['node'=>$id,'role'=>'managed'];
		$db['nodes']['monitor']=$row+['node'=>'monitor','role'=>'monitor'];
	});
	$password='Initial test passphrase';
	$name = 'fleet-user-support';
	$state='available'; $disabled=false; $count=0;
	$exchange = static function(string $path,array $body) use (&$count,&$state,&$disabled,$id,$password,$name): array {
		$count++;
		if ($path === \FreeSense\Fleet\NodeCallback::USERS_APPLY) {
			usersCheck($state === 'available' ? $body['password'] === $password : !isset($body['password']),'Unexpected password in account change.');
			$state='owned'; $disabled=$body['disabled'];
		} else usersCheck($body===['name'=>$name],'Preview did not send just the account name.');
		$values=(object)['node'=>$id,'name'=>$name,'state'=>$state,'description'=>$state==='owned'?'Support':null,
			'disabled'=>$state==='owned'?$disabled:null,'revision'=>str_repeat('a',64)];
		return [200,(object)['data'=>(object)['values'=>$values]]];
	};
	$page=new UserPage($config,$exchange);
	$doc=new DOMDocument();
	$preview=['node'=>$id,'name'=>$name,'description'=>'Support','disabled'=>false];
	usersCheck(count($page->values()['nodes'])===1,'Monitor exposed management.');
	try { $page->execute('preview',['node'=>'monitor']+$preview,$doc); throw new LogicException('Monitor was previewed.'); } catch (DomainException) {}
	usersCheck($page->execute('preview',$preview,$doc)['result']==='Unclaimed','Available account comparison failed.');
	$apply=['node'=>$id,'approval'=>$page->values()['nodes'][0]['review']['approval'],'password'=>$password,'confirm'=>$password];
	try { $page->execute('apply',['confirm'=>'wrong']+$apply,$doc); throw new LogicException('Incorrect confirmation accepted.'); } catch (InvalidField) {}
	usersCheck($page->execute('apply',$apply,$doc)['result']==='Applied','Creation failed.');
	try { $page->execute('apply',$apply,$doc); throw new LogicException('A consumed preview was reused.'); } catch (DomainException) {}
	usersCheck($page->execute('preview',$preview,$doc)['result']==='In sync','Matching account mismatch.');
	usersCheck($page->execute('preview',['disabled'=>true]+$preview,$doc)['result']==='Different','Change was not previewed.');
	$approval=$page->values()['nodes'][0]['review']['approval'];
	usersCheck($page->execute('apply',['node'=>$id,'approval'=>$approval],$doc)['result']==='Applied','Existing account could not be disabled.');
	usersCheck($count===5 && !str_contains($vault->inspect(static fn(array $db): string=>json_encode($db)),$password),'Password was kept or a rejected request reached the peer.');
	echo "Fleet Users reviewed create, update, one-time approval, status and grant tests passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
