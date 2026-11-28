<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\{FileAttachment, FormError};
use FreeSense\Packages\Tftp\{FileManager, PortableArchive};
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/ftp/FreeSense-pkg-tftpd/files/usr/local/FreeSense/lib/Packages/Tftp/';
foreach (['FileBackup', 'UploadBatch', 'PortableArchive', 'FileManager'] as $class) require $lib . $class . '.php';

function check(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function packTftp(FileManager $manager, string $dest): int {
	$file = $manager->archive();
	check($file->archive && $file->filename === 'tftp.bak.tgz', 'Invalid archive identity.');
	$writer = fopen($dest, 'wb');
	try { check($file->copyTo($writer) === $file->size, 'Incomplete transfer.'); }
	finally { fclose($writer); }
	return $file->size;
}
function tarRead(array $argv): string {
	$result = CommandOutput::read(['/usr/bin/tar', ...$argv], 16384);
	check($result->exitCode === 0, 'The native tar reader refused the export.');
	return $result->stdout;
}
function expectRefused(FileManager $manager, int $status): void {
	try {
		$manager->archive();
		throw new RuntimeException('The export did not refuse an invalid collection.');
	} catch (FormError $error) {
		check($error->status === $status, 'Unexpected refusal.');
	}
}

$work = realpath(sys_get_temp_dir()) . '/fs-tftp-archive-' . bin2hex(random_bytes(10));
mkdir($work, 0700);
$root = "$work/boot";
mkdir($root, 0755);
$manager = new FileManager($root, backupDirectory: "$work/backup");
$archive = "$work/download";
try {
	packTftp($manager, $archive);
	check(tarRead(['-tzf', $archive]) === "tftpboot/\n", 'The empty archive was not portable.');
	$binary = "\0boot\xff\x82";
	$files = ['0' => $binary, str_repeat('x',100) => str_repeat('a',512), str_repeat('y',101) => '', str_repeat('z',128) => 'long'];
	foreach ($files as $name => $bytes) {
		file_put_contents("$root/$name", $bytes);
		chmod("$root/$name", 0644);
	}
	symlink("$work/outside", "$root/linked");
	file_put_contents("$work/outside", 'outside');
	link("$work/outside", "$root/hard");
	mkdir("$root/subdirectory");
	file_put_contents("$root/.hidden", 'private');
	$initial = $manager->values();
	packTftp($manager, $archive);
	$paths = explode("\n", rtrim(tarRead(['-tzf',$archive]),"\n"));
	check($paths === ['tftpboot/', ...array_map(fn($name) => "tftpboot/$name",array_keys($files))], 'Unexpected archive paths.');
	foreach ($files as $name => $contents) {
		check(tarRead(['-xzOf',$archive,"tftpboot/$name"]) === $contents, 'Tar member data changed.');
	}
	check(!file_exists("$work/backup") && $initial === $manager->values(), 'Read-only export mutated package state.');
	file_put_contents("$root/private", 'excluded');
	chmod("$root/private",0600);
	expectRefused($manager,409);
	unlink("$root/private");

	// Deliver an actual compressed body larger than the individual-file ceiling, within a fixed PHP heap.
	foreach (['large1','large2'] as $name) {
		$file=fopen("$root/$name",'wb');
		for ($n=0;$n<520;++$n) fwrite($file,random_bytes(65536));
		fclose($file);
		chmod("$root/$name",0644);
	}
	memory_reset_peak_usage();
	$baseline=memory_get_usage(true);
	$bytes=packTftp($manager,$archive);
	check($bytes>FileAttachment::MAX_BYTES && memory_get_peak_usage(true)-$baseline<8388608,'Large archive exceeded allocation bounds or used the one-file size limit.');
	unlink("$root/large1"); unlink("$root/large2");
	for ($i=0;$i<5;++$i) {
		$file=fopen("$root/limit-$i",'wb');ftruncate($file,FileAttachment::MAX_BYTES);fclose($file);
	}
	expectRefused($manager,413);
	echo "Portable TFTP tar/gzip, PAX paths, empty/binary/large collections, scoped ownership, unchanged snapshot and input limits passed ($bytes compressed bytes).\n";
} finally {
	foreach (new FilesystemIterator($root) as $entry) {
		$path=$entry->getPathname();
		if ($entry->isDir() && !$entry->isLink()) rmdir($path); else unlink($path);
	}
	foreach ([$archive,"$work/outside"] as $path) if (is_file($path)) unlink($path);
	rmdir($root); rmdir($work);
}
