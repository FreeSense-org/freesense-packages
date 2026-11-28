<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use Closure;
use DomainException;
use FreeSense\Http\UploadedFile;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use SQLite3;

/** One local management snapshot. The file manager holds its directory lock for all operations. */
final readonly class FileBackup {
	public const int MAX_BYTES = 268435456;
	public const int MAX_FILE_BYTES = 67108864;
	private const int FORMAT = 0x46535431; // FS T1
	private string $path;

	public function __construct(private string $directory) {
		$this->path="$directory/files.sqlite";
	}

	private function privateFile(string $path): bool {
		clearstatcache(true,$path);
		$stat=@lstat($path);
		if ($stat===false) return false;
		if (realpath($path)!==$path || $stat['uid']!==0 || $stat['nlink']!==1 || ($stat['mode'] & 0177777)!==0100600) {
			throw new RuntimeException('The local TFTP backup has unsafe ownership or permissions.');
		}
		return true;
	}

	private function open(): ?SQLite3 {
		if (@lstat($this->directory)===false) return null;
		new PrivateServiceState($this->directory);
		if (!$this->privateFile($this->path)) return null;
		$db=new SQLite3($this->path,SQLITE3_OPEN_READONLY);
		$db->enableExceptions(true);
		$db->exec('PRAGMA trusted_schema=OFF');
		if ($db->querySingle('PRAGMA application_id')!==self::FORMAT || $db->querySingle('PRAGMA user_version')!==1) {
			throw new RuntimeException('The saved file is not a FreeSense 1.2 TFTP backup.');
		}
		return $db;
	}

	private function metadata(SQLite3 $db): array {
		$row=$db->querySingle('SELECT revision, digest, created, files, bytes FROM snapshot WHERE id=1',true);
		if (!is_string($row['revision']??null) || !preg_match('/\A[0-9a-f]{64}\z/',$row['revision'])
			|| !is_string($row['digest']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['digest'])
			|| !is_int($row['created']) || $row['created']<1 || !is_int($row['files']) || $row['files']<0 || $row['files']>FileManager::MAX_FILES
			|| !is_int($row['bytes']) || $row['bytes']<0 || $row['bytes']>self::MAX_BYTES) {
			throw new RuntimeException('The local TFTP snapshot metadata is invalid.');
		}
		return $row;
	}

	public function summary(): ?array {
		$db=$this->open();
		if ($db===null) return null;
		try {
			$row=$this->metadata($db);
			unset($row['digest']);
			return $row;
		}
		finally { $db->close(); }
	}

	public function create(string $root,array $entries): void {
		$total=0;
		foreach ($entries as $id) {
			if ($id[2]>self::MAX_FILE_BYTES || ($total+=$id[2])>self::MAX_BYTES) {
				throw new DomainException('A local backup supports up to 64 MiB per file and 256 MiB in total.');
			}
		}
		if (count($entries)>FileManager::MAX_FILES) throw new DomainException('The TFTP backup file limit was exceeded.');
		new PrivateServiceState($this->directory);
		$this->privateFile($this->path);
		$next=$this->directory.'/next.sqlite';
		// A process may have exited during a previous copy. The published database is separate.
		if ($this->privateFile($next) && !unlink($next)) throw new RuntimeException('Could not retire the incomplete backup.');
		$file=fopen($next,'xb');
		if ($file===false) throw new RuntimeException('Could not stage the local TFTP backup.');
		try {
			if (!chmod($next,0600)) throw new RuntimeException('Could not protect the local backup.');
			$db=new SQLite3($next,SQLITE3_OPEN_READWRITE);
			$db->enableExceptions(true);
			try {
				$db->exec('PRAGMA journal_mode=MEMORY');
				$db->exec('PRAGMA application_id='.self::FORMAT);
				$db->exec('PRAGMA user_version=1');
				$db->exec('BEGIN');
				$db->exec('CREATE TABLE snapshot(id INTEGER PRIMARY KEY, revision TEXT, digest TEXT, created INTEGER, files INTEGER, bytes INTEGER)');
				$db->exec('CREATE TABLE members(name TEXT UNIQUE, size INTEGER, sha256 TEXT, data BLOB)');
				$insert=$db->prepare('INSERT INTO members(name,size,data) VALUES (:name,:size,zeroblob(:size))');
				$update=$db->prepare('UPDATE members SET sha256=:sha WHERE rowid=:id');
				$manifest=hash_init('sha256');
				foreach ($entries as $name=>$id) {
					$name=(string)$name;
					$path="$root/$name";
					$source=fopen($path,'rb');
					if ($source===false) throw new RuntimeException('Could not open a managed TFTP file.');
					try {
						$stat=fstat($source);
						if (!$stat || $stat['dev']!==$id[0] || $stat['ino']!==$id[1] || FileManager::identity($path)!==$id) {
							throw new DomainException('A managed TFTP file changed during backup.');
						}
						$insert->bindValue(':name',$name,SQLITE3_TEXT);
						$insert->bindValue(':size',$id[2],SQLITE3_INTEGER);
						$insert->execute()->finalize();
						$row=$db->lastInsertRowID();
						$blob=$db->openBlob('members','data',$row,'main',SQLITE3_OPEN_READWRITE);
						if ($blob===false) throw new RuntimeException('Could not open the staged TFTP file data.');
						try { $hash=self::copyAndHash($source,$blob,$id[2]); }
						finally { fclose($blob); }
						if (FileManager::identity($path)!==$id) throw new DomainException('A managed TFTP file changed during backup.');
						self::member($manifest,$name,$id[2],$hash);
						$update->bindValue(':sha',$hash,SQLITE3_TEXT);
						$update->bindValue(':id',$row,SQLITE3_INTEGER);
						$update->execute()->finalize();
					} finally { fclose($source); }
				}
				$insert->close();
				$update->close();
				$save=$db->prepare('INSERT INTO snapshot VALUES (1,:rev,:digest,:created,:files,:bytes)');
				$save->bindValue(':rev',bin2hex(random_bytes(32)),SQLITE3_TEXT);
				$save->bindValue(':digest',hash_final($manifest),SQLITE3_TEXT);
				$save->bindValue(':created',time(),SQLITE3_INTEGER);
				$save->bindValue(':files',count($entries),SQLITE3_INTEGER);
				$save->bindValue(':bytes',$total,SQLITE3_INTEGER);
				$save->execute()->finalize();
				$save->close();
				$db->exec('COMMIT');
			} finally { $db->close(); }
			if (!fsync($file) || !rename($next,$this->path)) throw new RuntimeException('Could not publish the local TFTP backup.');
			$parent=fopen($this->directory,'rb');
			if ($parent===false) throw new RuntimeException('Cannot confirm local backup durability.');
			try { if (!fsync($parent)) throw new RuntimeException('Cannot confirm local backup durability.'); }
			finally { fclose($parent); }
		} finally {
			fclose($file);
			if (is_file($next)) unlink($next);
		}
	}

	private static function member(\HashContext $manifest,string $name,int $size,string $hash): void {
		hash_update($manifest,json_encode([$name,$size,$hash],JSON_THROW_ON_ERROR)."\n");
	}

	private static function copyAndHash(mixed $source,mixed $target,int $size): string {
		$hash=hash_init('sha256');
		while ($size>0) {
			$bytes=fread($source,min($size,65536));
			if (!is_string($bytes) || $bytes==='' || fwrite($target,$bytes)!==strlen($bytes)) {
				throw new RuntimeException('Could not copy the complete TFTP file.');
			}
			hash_update($hash,$bytes);
			$size-=strlen($bytes);
		}
		if (fread($source,1)!=='') throw new DomainException('The TFTP file grew during backup.');
		return hash_final($hash);
	}

	public function restore(Closure $publish): void {
		$db=$this->open()??throw new DomainException('Create a local TFTP backup before restoring files.');
		try {
			$meta=$this->metadata($db);
			$result=$db->query('SELECT rowid,name,size,sha256,length(data) AS actual FROM members ORDER BY name');
			$manifest=hash_init('sha256');
			$files=[];
			$total=0;
			while ($row=$result->fetchArray(SQLITE3_ASSOC)) {
				if (!is_string($row['name']) || !UploadedFile::validFilename($row['name']) || !is_int($row['size'])
					|| $row['size']<0 || $row['size']>self::MAX_FILE_BYTES || $row['size']!==$row['actual']
					|| !is_string($row['sha256']) || !preg_match('/\A[0-9a-f]{64}\z/',$row['sha256'])
					|| count($files)>=$meta['files'] || ($total+=$row['size'])>$meta['bytes']) {
					throw new RuntimeException('The local TFTP snapshot contains an invalid member.');
				}
				self::member($manifest,$row['name'],$row['size'],$row['sha256']);
				$files[]=new UploadedFile($row['name'],$row['size'],static function() use ($db,$row) {
					$blob=$db->openBlob('members','data',$row['rowid']);
					if ($blob===false) throw new RuntimeException('Could not open a saved TFTP file.');
					$hash=hash_init('sha256');
					if (hash_update_stream($hash,$blob)!==$row['size'] || !hash_equals($row['sha256'],hash_final($hash)) || !rewind($blob)) {
						fclose($blob);
						throw new RuntimeException('A saved TFTP file failed its integrity check.');
					}
					return $blob;
				});
			}
			$result->finalize();
			if (count($files)!==$meta['files'] || $total!==$meta['bytes']
				|| !hash_equals($meta['digest'],hash_final($manifest))) throw new RuntimeException('The local TFTP snapshot is incomplete.');
			if ($files) $publish($files);
		} finally { $db->close(); }
	}
}
