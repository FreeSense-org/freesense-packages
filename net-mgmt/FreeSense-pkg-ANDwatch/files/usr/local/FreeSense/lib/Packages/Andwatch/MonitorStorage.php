<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Andwatch;

use FreeSense\System\{CommandOutput,PrivateServiceState};
use RuntimeException;

/** Isolate native observation history. Bootstrap stock address classification without a network transfer. */
final class MonitorStorage {
	private const array INPUTS=['ma_l.csv','ma_m.csv','ma_s.csv'];

	private static function checkFile(string $path):void {
		clearstatcache(true,$path);
		$st=@lstat($path);
		if ($st!==false && (($st['mode']&0170022)!==0100000 || $st['uid']!==0 || $st['nlink']!==1 || realpath($path)!==$path)) {
			throw new RuntimeException('Unsafe ANDwatch database path.');
		}
	}

	public static function prepare(array $devices):void {
		$dir=MonitorRuntime::DATA;
		new PrivateServiceState($dir);
		foreach (['ma_db',...$devices] as $name) {
			foreach (['.sqlite','.sqlite-journal','.sqlite-wal','.sqlite-shm'] as $suffix) self::checkFile($dir.'/'.$name.$suffix);
		}
		$library=$dir.'/ma_db.sqlite';
		if (is_file($library)) return;
		foreach (['-journal','-wal','-shm'] as $suffix) {
			if (file_exists($library.$suffix)) throw new RuntimeException('Unclaimed ANDwatch vendor database journal.');
		}
		$stage=$dir.'/.initialize-'.bin2hex(random_bytes(12));
		new PrivateServiceState($stage);
		try {
			foreach (self::INPUTS as $name) {
				if (file_put_contents($stage.'/'.$name,"Registry,Assignment,Organization Name,Organization Address\n")===false) {
					throw new RuntimeException('Cannot initialize the local ANDwatch library.');
				}
			}
			$result=CommandOutput::read(['/usr/bin/timeout','-k','2','12','/usr/local/bin/andwatch-update-ma','-D','-L',$stage],8192);
			$file=$stage.'/ma_db.sqlite';
			self::checkFile($file);
			if ($result->exitCode!==0 || !is_file($file) || !chmod($file,0600)) throw new RuntimeException('Could not initialize the offline ANDwatch library.');
			// Only this owner publishes in this root-private directory, under the service lock.
			// Rename keeps the destination a complete, single-link database even on interruption.
			clearstatcache(true,$library);
			if (@lstat($library)!==false || !rename($file,$library)) throw new RuntimeException('The ANDwatch vendor database destination is occupied.');
		} finally {
			foreach ([...self::INPUTS,'ma_db.sqlite','ma_db.sqlite-journal','ma_db.sqlite-shm','ma_db.sqlite-wal'] as $name) {
				$path=$stage.'/'.$name;
				if (is_file($path)) unlink($path);
			}
			rmdir($stage);
		}
	}
}

