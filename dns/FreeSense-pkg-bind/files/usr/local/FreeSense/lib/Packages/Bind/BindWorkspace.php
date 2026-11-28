<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** A pair of root-owned chroots lets named-checkconf load the next generation while the previous agent answers. */
final readonly class BindWorkspace {
	public string $root;
	private string $owner;

	public function __construct(string $directory, string $slot) {
		if (!in_array($slot, ['a','b'], true)) throw new RuntimeException('Invalid BIND working slot.');
		$this->root = "$directory/slot-$slot";
		$this->owner = "$directory/slot-$slot.owner";
	}

	private function ownership(bool $create): void {
		$identity = PrivateFile::read($this->owner, 128);
		if ($identity === null) {
			if (!$create || @lstat($this->root) !== false) throw new RuntimeException('An unclaimed BIND working slot already exists.');
			// Persist the creation intent before mkdir so an interrupted first start can finish without adopting a foreign slot.
			$identity = "creating\n";
			PrivateFile::replace($this->owner,$identity);
		}
		if ($identity === "creating\n") {
			if (!$create || (@lstat($this->root) === false && !mkdir($this->root, 0700))) {
				throw new RuntimeException('Cannot create the managed BIND chroot.');
			}
			$st = lstat($this->root);
			if (!$st || realpath($this->root) !== $this->root || $st['uid'] !== 0 || $st['gid'] !== 0
				|| !in_array($st['mode'] & 0177777,[0040700,0040755],true) || scandir($this->root) !== ['.','..'] || !chmod($this->root,0755)) {
				throw new RuntimeException('Cannot recover the incomplete BIND working slot.');
			}
			$identity = $st['dev'] . ':' . $st['ino'] . "\n";
			PrivateFile::replace($this->owner,$identity);
		}
		clearstatcache(true,$this->root);
		$st = lstat($this->root);
		if (!$st || realpath($this->root) !== $this->root || $st['uid'] !== 0 || ($st['mode'] & 0177777) !== 0040755) {
			throw new RuntimeException('Unsafe BIND chroot ownership.');
		}
		$actual = $st['dev'] . ':' . $st['ino'] . "\n";
		if ($identity !== $actual) {
			throw new RuntimeException('The managed BIND chroot identity changed.');
		}
	}

	private function fileNames(bool $inactive = false): array {
		$names = [];
		foreach (array_diff(scandir($this->root), ['.', '..', 'work']) as $name) {
			$file = $this->root . '/' . $name;
			$st = lstat($file);
			if ($inactive && preg_match('/\A\.config-[0-9a-v]{12}[0-9a-f][A-Za-z0-9]{6}\z/',$name) && $st && realpath($file) === $file
				&& $st['uid'] === 0 && $st['gid'] === 0 && ($st['mode'] & 0177777) === 0100600 && $st['nlink'] === 1) {
				// PHP 8.6 tempnam adds 13 low-to-high base32 digits, then six mkstemp characters to PrivateFile's prefix.
				if (!unlink($file)) throw new RuntimeException('Cannot discard an incomplete BIND input.');
				continue;
			}
			if (!preg_match('/\A(?:named\.conf|zone-[a-f0-9]{32}\.db)\z/', $name)
				|| !$st || realpath($file) !== $file || !in_array($st['mode'] & 0177777, [0100444,0100600], true)
				|| $st['uid'] !== 0 || $st['nlink'] !== 1) {
				throw new RuntimeException('An unowned file exists in the BIND chroot.');
			}
			$names[] = $name;
		}
		return $names;
	}

	public function prepare(array $files): void {
		$this->ownership(true);
		$work = $this->root . '/work';
		$account = CommandOutput::read(['/usr/bin/id','-u','bind'], 32);
		$uid = trim($account->stdout);
		if ($account->exitCode !== 0 || !preg_match('/\A[1-9][0-9]{0,9}\z/', $uid)) throw new RuntimeException('The native BIND account is unavailable.');
		if (@lstat($work) === false && !mkdir($work,0700)) {
			throw new RuntimeException('Cannot create the private BIND working directory.');
		}
		$st = lstat($work);
		if ($st && $st['uid'] === 0 && ($st['mode'] & 0177777) === 0040700 && realpath($work) === $work && scandir($work) === ['.','..']) {
			if (!chgrp($work,'bind') || !chown($work,(int)$uid)) throw new RuntimeException('Cannot provision the private BIND working directory.');
			clearstatcache(true,$work);
			$st = lstat($work);
		}
		if (!$st || realpath($work) !== $work || $st['uid'] !== (int)$uid || ($st['mode'] & 0177777) !== 0040700) {
			throw new RuntimeException('The native BIND working directory changed ownership.');
		}
		foreach ($this->fileNames(true) as $name) {
			if (!isset($files[$name]) && !unlink($this->root . '/' . $name)) throw new RuntimeException('Cannot retire the old BIND zone file.');
		}
		foreach ($files as $name => $bytes) {
			$path = $this->root . '/' . $name;
			PrivateFile::replace($path, $bytes);
			if (!chmod($path, 0444)) throw new RuntimeException('Cannot make the approved BIND input readable in its chroot.');
		}
		// -z loads the primary zone files as well as checking configuration syntax.
		$check = CommandOutput::read(['/usr/bin/timeout','-k','1','10','/usr/local/bin/named-checkconf','-t',$this->root,'-z','/named.conf'], 262144);
		if ($check->exitCode !== 0) throw new RuntimeException('The native BIND validator rejected the proposed configuration or zone files.');
	}

	public function intact(array $files): bool {
		$this->ownership(false);
		$names = $this->fileNames();
		if (count($names) !== count($files)) return false;
		foreach ($names as $name) {
			if (!isset($files[$name])) return false;
			$path = $this->root . '/' . $name;
			if ((fileperms($path) & 0777) !== 0444 || filesize($path) !== strlen($files[$name])
				|| !hash_equals(hash('sha256',$files[$name]),hash_file('sha256',$path))) return false;
		}
		return true;
	}

	/** Withdraw only root-owned input files beneath the recorded chroot. */
	public function withdraw(): void {
		$this->ownership(false);
		foreach ($this->fileNames() as $name) {
			if (!unlink($this->root . '/' . $name)) throw new RuntimeException('Cannot retire the stopped BIND configuration.');
		}
	}
}
