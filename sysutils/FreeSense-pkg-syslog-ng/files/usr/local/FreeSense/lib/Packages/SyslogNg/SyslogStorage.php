<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use FreeSense\Config\PrivateFile;
use FreeSense\System\{CommandOutput,PrivateServiceState};
use RuntimeException;

/** Own one selected current file and its private rotation workspace across rc starts. */
final readonly class SyslogStorage {
	public const string DATA = '/var/db/freesense-syslog-ng';
	private string $file;
	private string $folder;
	private string $receipt;

	public function __construct(private SyslogPolicy $policy, private string $ledger = self::DATA) {
		$this->file = SyslogConfiguration::file($policy);
		$key = hash('sha256',$this->file);
		$this->folder = dirname($this->file).'/.freesense-'.$key;
		$this->receipt = $ledger.'/'.$key.'.json';
	}

	private static function stat(string $path): ?array {
		clearstatcache(true,$path);
		$st = @lstat($path);
		return $st === false ? null : $st;
	}

	private static function id(array $st): array { return [$st['dev'],$st['ino']]; }

	private static function privateDirectory(string $path, bool $create): array {
		if (self::stat($path) === null && $create && !@mkdir($path,0700)) throw new RuntimeException('Cannot create the private log directory.');
		PrivateServiceState::requireDirectory($path);
		$st = self::stat($path);
		if ($st['gid'] !== 0) throw new RuntimeException('Unexpected group on the package log directory.');
		return $st;
	}

	private function directories(bool $create): void {
		$parts = explode('/',substr(dirname($this->file),strlen('/var/')));
		$path = '/var';
		foreach ($parts as $part) self::privateDirectory($path .= '/'.$part,$create);
	}

	private static function regular(string $path, int $maxLinks = 1): ?array {
		$st = self::stat($path);
		if ($st !== null && (realpath($path) !== $path || $st['uid'] !== 0 || $st['gid'] !== 0 || ($st['mode'] & 0177777) !== 0100600
			|| $st['nlink'] < 1 || $st['nlink'] > $maxLinks)) throw new RuntimeException('The package log has foreign ownership, links or permissions.');
		return $st;
	}

	private static function emptyFile(string $path): array {
		$oldMask = umask(0077);
		try { $handle = @fopen($path,'xb'); }
		finally { umask($oldMask); }
		if (!$handle) throw new RuntimeException('Cannot create a private log generation.');
		try { if (!fsync($handle)) throw new RuntimeException('Cannot persist the new log generation.'); }
		finally { fclose($handle); }
		return self::id(self::regular($path));
	}

	private function read(): ?array {
		$bytes = PrivateFile::read($this->receipt,131072);
		if ($bytes === null) return null;
		$row = json_decode($bytes,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($row) || array_keys($row) !== ['path','folder','current','next','archives'] || $row['path'] !== $this->file
			|| !is_array($row['archives']) || count($row['archives']) > 1100) throw new RuntimeException('Invalid package log receipt.');
		foreach ([$row['folder'],$row['current'],$row['next'],...array_values($row['archives'])] as $id) {
			if ($id !== null && (!is_array($id) || array_keys($id) !== [0,1] || !is_int($id[0]) || !is_int($id[1]) || $id[1] < 1)) {
				throw new RuntimeException('Invalid package log identity.');
			}
		}
		return $row;
	}

	private function write(array $row): void { PrivateFile::replace($this->receipt,json_encode($row,JSON_THROW_ON_ERROR)."\n"); }

	private function checkFolder(array $row): void {
		$this->directories(false);
		if (self::id(self::privateDirectory($this->folder,false)) !== $row['folder']) throw new RuntimeException('The private archive directory changed.');
	}

	/** Return only the canonical, single-link file in the currently approved generation. */
	public function current(): array {
		$row = $this->read();
		if ($row === null || $row['next'] !== null) throw new RuntimeException('The package log has an unconfirmed generation.');
		$this->checkFolder($row);
		$st = self::regular($this->file);
		if ($st === null || self::id($st) !== $row['current']) throw new RuntimeException('The current package log differs from its receipt.');
		return ['path'=>$this->file,'device'=>$st['dev'],'inode'=>$st['ino'],'uid'=>$st['uid'],'gid'=>$st['gid'],'mode'=>$st['mode'] & 07777];
	}

	/** Return the verified current log with its receipt-confirmed rotated generations, newest first. */
	public function currentSet(): array {
		$current = $this->current();
		$row = $this->read();
		if ($this->archives() !== $row['archives']) throw new RuntimeException('The private archive inventory differs from its receipt.');
		$names = array_keys($row['archives']);
		usort($names,static fn(string $a, string $b): int => (int)preg_replace('/\A.*\.([0-9]+)(?:\.(?:gz|bz2))?\z/','$1',
			$a) <=> (int)preg_replace('/\A.*\.([0-9]+)(?:\.(?:gz|bz2))?\z/','$1',$b));
		$archives = [];
		foreach ($names as $name) {
			[$device,$inode] = $row['archives'][$name];
			$archives[] = ['path'=>$this->folder.'/'.$name,'device'=>$device,'inode'=>$inode,'uid'=>0,'gid'=>0,'mode'=>0600,
				'codec'=>str_ends_with($name,'.gz') ? 'gz' : (str_ends_with($name,'.bz2') ? 'bz2' : 'plain')];
		}
		return ['current'=>$current,'archives'=>$archives];
	}

	public function interrupted(): bool { return ($this->read()['next'] ?? null) !== null; }

	public function prepare(): void {
		self::privateDirectory($this->ledger,true);
		$this->directories(true);
		$row = $this->read();
		if ($row === null) {
			if (self::stat($this->file) !== null || self::stat($this->folder) !== null) throw new RuntimeException(
				'The selected log or its archive directory already exists without package ownership.');
			$row = ['path'=>$this->file,'folder'=>null,'current'=>null,'next'=>null,'archives'=>[]];
			$this->write($row);
		}
		if ($row['folder'] === null) {
			$st = self::privateDirectory($this->folder,true);
			if (array_diff(scandir($this->folder),['.','..'])) throw new RuntimeException('Unclaimed entries occupy the new archive directory.');
			$row['folder'] = self::id($st);
			$this->write($row);
		}
		$this->checkFolder($row);
		$first = $this->folder.'/.first';
		if ($row['current'] === null) {
			if (self::stat($this->file) !== null) throw new RuntimeException('A foreign file occupies the selected log location.');
			$st = self::regular($first);
			if ($st !== null && $st['size'] !== 0) throw new RuntimeException('The staged initial log contains unexpected data.');
			$row['current'] = $st === null ? self::emptyFile($first) : self::id($st);
			$this->write($row);
		}
		if (($st=self::regular($first,2)) !== null) {
			if (self::id($st) !== $row['current']) throw new RuntimeException('The initial package log changed.');
			if (self::stat($this->file) === null && !link($first,$this->file)) throw new RuntimeException('Cannot install the new package log.');
			$installed = self::regular($this->file,2);
			if (self::id($installed) !== $row['current'] || !unlink($first)) throw new RuntimeException('Cannot confirm the initial log file.');
		}
		if ($row['next'] !== null) $this->finish($row,false);
		$this->current();
	}

	private function shadow(): string { return $this->folder.'/'.basename($this->file); }

	private function archives(): array {
		$found = [];
		$pattern = '/\A'.preg_quote(basename($this->file),'/').'\.[1-9][0-9]{0,2}(?:\.(?:gz|bz2))?\z/';
		foreach (new \FilesystemIterator($this->folder) as $entry) {
			$name = $entry->getFilename();
			if (in_array($name,[basename($this->file),'.next','.rotation.conf','.state'],true)) continue;
			if (str_starts_with($name,'.interrupted-') && preg_match('/\A\.interrupted-[0-9a-f]{32}\z/',$name)) {
				self::regular($entry->getPathname());
				continue;
			}
			if (!preg_match($pattern,$name) || count($found) >= 1100) throw new RuntimeException('An unrecognized file occupies the private archive directory.');
			$found[$name] = self::id(self::regular($entry->getPathname()));
		}
		ksort($found,SORT_STRING);
		return $found;
	}

	private function finish(array $row, bool $completed): void {
		$st = self::regular($this->file,2);
		$current = $st === null ? null : self::id($st);
		if ($current !== $row['current'] && $current !== $row['next']) throw new RuntimeException('The live log matches neither approved rotation inode.');
		$shadow = $this->shadow();
		if (($st=self::regular($shadow,2)) !== null) {
			if (self::id($st) !== $row['current']) throw new RuntimeException('The archived source no longer has its approved identity.');
			if ($current === $row['current']) {
				if (!unlink($shadow)) throw new RuntimeException('Cannot release the current archive link.');
			} elseif (!rename($shadow,$this->folder.'/.interrupted-'.bin2hex(random_bytes(16)))) throw new RuntimeException('Cannot preserve the interrupted previous log.');
		}
		$next = $this->folder.'/.next';
		if (($st=self::regular($next)) !== null && (self::id($st) !== $row['next'] || !unlink($next))) throw new RuntimeException('Cannot release the inactive log generation.');
		$row['current'] = $current;
		$row['next'] = null;
		// After an interrupted native operation, unconfirmed archive changes are kept for operator recovery.
		if ($completed) $row['archives'] = $this->archives();
		$this->write($row);
	}

	public function rotate(bool $force): void {
		$this->current();
		$row = $this->read();
		if ($this->archives() !== $row['archives']) throw new RuntimeException('The private archive inventory changed. Inspect its files before rotating.');
		$next = $this->folder.'/.next';
		$shadow = $this->shadow();
		if (self::stat($next) !== null || self::stat($shadow) !== null) throw new RuntimeException('Unclaimed files occupy the rotation workspace.');
		foreach (['.state','.rotation.conf'] as $name) self::regular($this->folder.'/'.$name);
		$row['next'] = self::emptyFile($next);
		$this->write($row);
		if (!link($this->file,$shadow)) throw new RuntimeException('Cannot pin the previous log for rotation.');
		$cfg = $this->folder.'/.rotation.conf';
		PrivateFile::replace($cfg,SyslogConfiguration::rotation($this->policy,$shadow,$next));
		$args = ['/usr/bin/timeout','-k','1','60','/usr/local/sbin/logrotate','-s',$this->folder.'/.state'];
		if ($force) $args[] = '-f';
		$args[] = $cfg;
		// logrotate creates its state file with the caller's umask; keep it inside the private 0600 contract.
		$oldMask = umask(0077);
		try { $result = CommandOutput::read($args,4096); }
		finally { umask($oldMask); }
		if ($result->exitCode !== 0) throw new RuntimeException('Native log rotation did not finish. Reconcile the approved receiver before retrying.');
		$this->finish($row,true);
	}
}
