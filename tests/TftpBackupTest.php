<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Tftp\FileManager;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$lib=dirname(__DIR__).'/ftp/FreeSense-pkg-tftpd/files/usr/local/FreeSense/lib/Packages/Tftp';
foreach (['FileBackup','UploadBatch','FileManager'] as $name) require "$lib/$name.php";

function perform(FileManager $manager,string $op,?string $revision=null): array {
	return $manager->execute($op,['revision'=>$revision??$manager->values()['revision']],new DOMDocument());
}
function reject(Closure $op,string $type): void {
	try { $op(); } catch (Throwable $e) { if ($e instanceof $type) return; throw $e; }
	throw new RuntimeException('Expected backup refusal.');
}
if (($argv[1]??'')==='interrupt') {
	$manager=new FileManager($argv[2],static function(string $from,string $to): bool {
		$done=rename($from,$to);
		if ($done && basename($from)==='new.9') exit(31);
		return $done;
	},$argv[3]);
	perform($manager,'restore'); exit(32);
}
$tmp=realpath(sys_get_temp_dir()).'/fs-tftp-backup-'.bin2hex(random_bytes(8));
mkdir($tmp,0700);
$root="$tmp/tftpboot"; $dir="$tmp/private";
mkdir($root,0755);
try {
	$provider=new FileManager($root,backupDirectory:$dir);
	$initial=$provider->values();
	if ($initial['backup']!==null || is_dir($dir)) throw new RuntimeException('A read created storage.');
	reject(fn()=>perform($provider,'restore'),DomainException::class);
	$expected=[];
	foreach (range(0,11) as $i) {
		$name=$i===0?'0':"image-$i.bin";
		$bytes=$i===1?'':str_repeat("\0\xff\x80".chr($i),1000);
		$expected[$name]=$bytes;
		file_put_contents("$root/$name",$bytes);
	}
	file_put_contents("$tmp/external",'outside');
	symlink("$tmp/external","$root/skip-link");
	link("$tmp/external","$root/skip-hard");
	mkdir("$root/skip-directory");
	$first=perform($provider,'backup');
	$store="$dir/files.sqlite";
	if ($first['backup']['files']!==12 || $first['backup']['bytes']!==array_sum(array_map(strlen(...),$expected))
		|| (fileperms($store)&0777)!==0600 || (fileperms($dir)&0777)!==0700 || count($first['files'])!==12) {
		throw new RuntimeException('Wrong backup membership, byte count or permissions.');
	}
	$replaced=perform($provider,'backup');
	if ($first['revision']===$replaced['revision']) throw new RuntimeException('A replacement did not invalidate a prior restore review.');
	reject(fn()=>perform($provider,'restore',$first['revision']),DomainException::class);
	foreach ($expected as $name=>$bytes) file_put_contents("$root/$name",'changed');
	unlink("$root/0");
	file_put_contents("$root/later",'keep');
	$child=proc_open([PHP_BINARY,__FILE__,'interrupt',$root,$dir],[STDIN,STDOUT,STDERR],$pipes);
	if (proc_close($child)!==31) throw new RuntimeException('The restore process did not interrupt the transaction.');
	$after=(new FileManager($root,backupDirectory:$dir))->values();
	foreach ($expected as $name=>$bytes) {
		if ($name===0 ? file_exists("$root/0") : file_get_contents("$root/$name")!=='changed') throw new RuntimeException('An interrupted restore left a partial publication.');
	}
	perform($provider,'restore',$after['revision']);
	foreach ($expected as $name=>$bytes) if (file_get_contents("$root/$name")!==$bytes || (fileperms("$root/$name")&0777)!==0640) {
		throw new RuntimeException('Restored bytes or permissions differed.');
	}
	if (file_get_contents("$root/later")!=='keep' || file_get_contents("$tmp/external")!=='outside') throw new RuntimeException('Restoration touched an unrelated file.');
	$bad=new SQLite3($store);
	$bad->exec("UPDATE members SET name='unexpected' WHERE name='image-9.bin'");
	reject(fn()=>perform($provider,'restore'),RuntimeException::class);
	if (file_exists("$root/unexpected")) throw new RuntimeException('Tampered member identity reached publication.');
	$bad->exec("UPDATE members SET name='image-9.bin',data=randomblob(size) WHERE name='unexpected'"); $bad->close();
	file_put_contents("$root/image-10.bin",'must survive');
	reject(fn()=>perform($provider,'restore'),RuntimeException::class);
	if (file_get_contents("$root/image-10.bin")!=='must survive' || file_exists("$root/.freesense-uploads")) throw new RuntimeException('Corrupt snapshot was published.');
	$huge=fopen("$root/huge",'wb'); ftruncate($huge,67108865); fclose($huge);
	$before=hash_file('sha256',$store);
	reject(fn()=>perform($provider,'backup'),DomainException::class);
	if (hash_file('sha256',$store)!==$before) throw new RuntimeException('Failed backup overwrote the last snapshot.');
	unlink("$root/huge");
	unlink($store); symlink("$tmp/external",$store);
	$damaged=$provider->values();
	if (!$damaged['backupUnavailable'] || !in_array('later',$damaged['files'],true)) throw new RuntimeException('A damaged backup broke file management.');
	reject(fn()=>perform($provider,'backup'),DomainException::class);
	reject(fn()=>perform($provider,'restore'),DomainException::class);
	$provider->execute('remove',['revision'=>$damaged['revision'],'filename'=>'later'],new DOMDocument());
	if (file_get_contents("$tmp/external")!=='outside' || file_exists("$root/later")) throw new RuntimeException('Unsafe backup redirected a file operation.');
	unlink($store);
	foreach ($expected as $name=>$bytes) unlink("$root/$name");
	if (perform($provider,'backup')['backup']['files']!==0 || perform($provider,'restore')['files']!==[]) throw new RuntimeException('Empty backup did not round trip.');
	echo "Local TFTP blank and binary files, more than eight members, private storage, stale review, overlay restore, incomplete publication recovery and corruption refusal passed.\n";
} finally {
	$files=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) {
		if ($file->isDir() && !$file->isLink()) rmdir($file->getPathname()); else unlink($file->getPathname());
	}
	rmdir($tmp);
}
