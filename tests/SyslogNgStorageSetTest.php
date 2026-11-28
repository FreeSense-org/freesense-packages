<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\SyslogNg\{SyslogPolicy,SyslogStorage};

// Requires root (the storage owner checks demand uid 0) and a writable /var.
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__).'/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg';
foreach (['SyslogPolicy','SyslogConfiguration','SyslogStorage'] as $name) require_once "$lib/$name.php";

function setCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }

if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) { echo "Skipped: requires root.\n"; exit(0); }

$token = bin2hex(random_bytes(6));
$dir = "/var/fstest-$token";
$ledger = "/var/fstest-ledger-$token";
$policy = (new ReflectionClass(SyslogPolicy::class))->newInstanceWithoutConstructor();
(function() use ($dir): void {
	$this->settings = ['logDirectory'=>$dir,'logFile'=>'rx.log','archiveFrequency'=>'daily','compress'=>true,'compression'=>'gz','maxArchives'=>30];
	$this->listeners = [];
})->call($policy);

try {
	$storage = new SyslogStorage($policy,$ledger);
	$storage->prepare();
	$set = $storage->currentSet();
	setCheck($set['archives'] === [] && $set['current']['path'] === "$dir/rx.log",'A fresh log must have no archives.');

	$folder = dirname($dir.'/rx.log').'/.freesense-'.hash('sha256',"$dir/rx.log");
	foreach (['rx.log.10','rx.log.2.bz2','rx.log.1.gz'] as $name) { file_put_contents("$folder/$name",'x'); chmod("$folder/$name",0600); }
	$read = new ReflectionMethod($storage,'read'); $write = new ReflectionMethod($storage,'write'); $inventory = new ReflectionMethod($storage,'archives');

	setCheck((function() use ($storage): bool { try { $storage->currentSet(); return false; } catch (RuntimeException) { return true; } })()
		=== true,'Unreceipted archives must be refused.');

	$row = $read->invoke($storage);
	$row['archives'] = $inventory->invoke($storage);
	$write->invoke($storage,$row);
	$set = $storage->currentSet();
	setCheck(array_map(static fn(array $a): string => basename($a['path']),$set['archives']) === ['rx.log.1.gz','rx.log.2.bz2','rx.log.10'],
		'Archives must be newest first by number.');
	setCheck(array_column($set['archives'],'codec') === ['gz','bz2','plain'],'Archive codecs are wrong.');
	foreach ($set['archives'] as $a) setCheck($a['uid'] === 0 && $a['gid'] === 0 && $a['mode'] === 0600 && $a['inode'] > 0,'Archive identity is incomplete.');

	// Create the replacement while the original still exists so the two cannot share an inode number.
	file_put_contents("$folder/.swap",'y'); chmod("$folder/.swap",0600); rename("$folder/.swap","$folder/rx.log.2.bz2");
	$refused = false;
	try { $storage->currentSet(); } catch (RuntimeException) { $refused = true; }
	setCheck($refused,'A replaced archive inode must be refused.');
	echo "Syslog-ng archive set checks passed.\n";
} finally {
	foreach ([$dir,$ledger] as $path) if (is_dir($path)) exec('rm -rf '.escapeshellarg($path));
}
