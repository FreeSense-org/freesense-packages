<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\UploadedFile;
use FreeSense\Packages\Tftp\FileManager;

$package = dirname(__DIR__) . '/ftp/FreeSense-pkg-tftpd/files/usr/local';
require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require $package . '/FreeSense/lib/Packages/Tftp/FileManager.php';
require $package . '/FreeSense/lib/Packages/Tftp/FileBackup.php';
require $package . '/FreeSense/lib/Packages/Tftp/UploadBatch.php';
function executeTftp(FileManager $provider, string $command, array $values): array {
	return $provider->execute($command, $values, new DOMDocument());
}
if (($argv[1] ?? '') === 'interrupt') {
	$incoming = new FileManager($argv[2], static function (string $from, string $to): bool {
		$ok = rename($from, $to);
		if ($ok && basename($from) === 'new.0') {
			exit(17);
		}
		return $ok;
	},dirname($argv[2]).'/private');
	executeTftp($incoming, 'upload', ['revision' => $argv[3],
		'file' => [uploadFixture('0', 'replacement'), uploadFixture('next', 'never published')]]);
	exit(15);
}
if (($argv[1] ?? '') === 'writer') {
	$incoming = new FileManager($argv[2],backupDirectory:dirname($argv[2]).'/private');
	try {
		executeTftp($incoming, 'upload', ['revision' => $argv[3], 'file' => [uploadFixture($argv[4], $argv[4])]]);
		exit(0);
	} catch (DomainException) {
		exit(3);
	}
}
$descriptor = json_decode(file_get_contents($package . '/share/FreeSense/web-packages/tftp.json'), true, flags: JSON_THROW_ON_ERROR);
if ($descriptor['provider'] !== FileManager::class || $descriptor['pageGrant'] !== 'page-services-tftpd') {
	throw new RuntimeException('File provider does not match its registered page.');
}
$work = realpath(sys_get_temp_dir()) . '/freesense-tftp-' . bin2hex(random_bytes(12));
mkdir($work, 0700);
$root = "$work/tftpboot";
mkdir($root, 0755);
function refused(string $type, Closure $action): void {
	try {
		$action();
	} catch (Throwable $error) {
		if ($error instanceof $type) {
			return;
		}
		throw $error;
	}
	throw new RuntimeException('Expected refusal did not occur.');
}
function uploadFixture(string $filename, string $bytes, ?int $size = null): UploadedFile {
	return new UploadedFile($filename, $size ?? strlen($bytes), static function () use ($bytes) {
		$file = fopen('php://temp', 'w+b');
		fwrite($file, $bytes);
		rewind($file);
		return $file;
	});
}
try {
	file_put_contents("$root/b.img", 'two');
	file_put_contents("$root/0", 'numeric filename');
	mkdir("$root/sub");
	file_put_contents("$work/keep", 'outside');
	symlink("$work/keep", "$root/link");
	link("$work/keep", "$root/hardlink");
	$page = new FileManager($root,backupDirectory:"$work/private");
	$first = $page->values();
	if ($first['files'] !== ['0', 'b.img'] || $first !== $page->values()) {
		throw new RuntimeException('Listed files or revision were unexpected.');
	}
	foreach (['../keep', '/etc/passwd', 'sub/inside', 'sub', 'link', 'hardlink', '.hidden', str_repeat('a', 129)] as $name) {
		refused(InvalidArgumentException::class, fn() => executeTftp($page, 'remove', ['filename' => $name, 'revision' => $first['revision']]));
	}
	rename("$root/b.img", "$work/old");
	file_put_contents("$root/b.img", 'two');
	refused(DomainException::class, fn() => executeTftp($page, 'remove', ['filename' => 'b.img', 'revision' => $first['revision']]));
	$current = $page->values();
	$after = executeTftp($page, 'remove', ['filename' => 'b.img', 'revision' => $current['revision']]);
	if ($after['files'] !== ['0'] || file_exists("$root/b.img") || $after !== $page->values()
		|| file_get_contents("$work/keep") !== 'outside') {
		throw new RuntimeException('Removal did not preserve the other files.');
	}
	refused(DomainException::class, fn() => executeTftp($page, 'remove', ['filename' => '0', 'revision' => $current['revision']]));
	$put = fn(UploadedFile $file, string $revision) => executeTftp($page, 'upload', ['revision' => $revision, 'file' => [$file]]);
	foreach ([uploadFixture('x', 'bytes', 2), uploadFixture('x', 'x', 3),
		uploadFixture('x', '', 67108865), uploadFixture('../keep', '')] as $bad) {
		refused(InvalidArgumentException::class, fn() => $put($bad, $after['revision']));
	}
	foreach (['link', 'hardlink', 'sub'] as $target) {
		refused(DomainException::class, fn() => $put(uploadFixture($target, 'x'), $after['revision']));
	}
	$bytes = "\0\xff\x80\r\nboot\0";
	$uploaded = $put(uploadFixture('firmware.bin', $bytes), $after['revision']);
	if (file_get_contents("$root/firmware.bin") !== $bytes || (fileperms("$root/firmware.bin") & 0777) !== 0640) {
		throw new RuntimeException('Uploaded binary bytes or file mode did not match.');
	}
	refused(DomainException::class, fn() => $put(uploadFixture('firmware.bin', 'stale'), $after['revision']));
	$empty = $put(uploadFixture('firmware.bin', ''), $uploaded['revision']);
	if ($empty['files'] !== ['0', 'firmware.bin'] || file_get_contents("$root/firmware.bin") !== ''
		|| glob("$root/.upload-*") !== [] || file_get_contents("$work/keep") !== 'outside') {
		throw new RuntimeException('The atomic upload replacement did not leave the expected files.');
	}
	$writers = [];
	foreach (['one', 'two'] as $name) {
		$writers[] = proc_open([PHP_BINARY, __FILE__, 'writer', $root, $empty['revision'], $name], [], $pipes);
	}
	$codes = array_map(proc_close(...), $writers);
	sort($codes);
	if ($codes !== [0, 3]) {
		throw new RuntimeException('Concurrent uploads did not serialize against a single revision.');
	}
	$batch = fn(array $files) => executeTftp($page, 'upload', ['revision' => $page->values()['revision'], 'file' => $files]);
	$valid = uploadFixture('new', 'new file');
	foreach ([[], array_fill(0, 9, $valid), [$valid, $valid], [$valid, uploadFixture('two.invalid', '', 67108864)],
		[$valid, uploadFixture('bad', 'not the declared size', 1)]] as $invalid) {
		refused(InvalidArgumentException::class, fn() => $batch($invalid));
		if (file_exists("$root/new") || file_exists("$root/.freesense-uploads")) {
			throw new RuntimeException('Invalid member left an observable partial upload.');
		}
	}
	$impeded = new FileManager($root, static fn(string $from, string $to): bool =>
		basename($from) !== 'new.1' && rename($from, $to), "$work/private");
	refused(RuntimeException::class, fn() => executeTftp($impeded, 'upload', ['revision' => $page->values()['revision'],
		'file' => [uploadFixture('0', 'changed'), uploadFixture('next', 'unpublished')]]));
	if (file_get_contents("$root/0") !== 'numeric filename' || file_exists("$root/next") || file_exists("$root/.freesense-uploads")) {
		throw new RuntimeException('A mid-publication failure did not roll back all changes.');
	}
	$process = proc_open([PHP_BINARY, __FILE__, 'interrupt', $root, $page->values()['revision']], [], $pipes);
	if (proc_close($process) !== 17 || file_get_contents("$root/0") !== 'replacement') {
		throw new RuntimeException('Interrupted after-publish state was not exercised.');
	}
	$page->values();
	if (file_get_contents("$root/0") !== 'numeric filename' || file_exists("$root/next") || file_exists("$root/.freesense-uploads")) {
		throw new RuntimeException('The next request failed to recover an interrupted transaction.');
	}
	$largest = str_repeat('a', 128);
	$maximum = new UploadedFile($largest, 67108864, static function () {
		$stream = tmpfile();
		ftruncate($stream, 67108864);
		return $stream;
	});
	$members = [$maximum];
	for ($i = 1; $i <= 7; ++$i) {
		$members[] = uploadFixture("member-$i", '');
	}
	$batch($members);
	if (filesize("$root/$largest") !== 67108864 || !is_file("$root/member-7")) {
		throw new RuntimeException('Maximum filename, bytes or file count were handled incorrectly.');
	}
	chmod($root, 0777);
	refused(RuntimeException::class, $page->values(...));
	chmod($root, 0755);
	symlink($root, "$work/alias");
	refused(RuntimeException::class, (new FileManager("$work/alias",backupDirectory:"$work/private"))->values(...));
	echo "TFTP file list, stale revisions, access boundaries, exact removal and atomic binary uploads passed.\n";
} finally {
	foreach (glob("$root/member-*") as $file) {
		unlink($file);
	}
	if (is_file("$root/" . str_repeat('a', 128))) {
		unlink("$root/" . str_repeat('a', 128));
	}
	foreach (["$work/alias", "$root/link", "$root/hardlink", "$root/b.img", "$root/0", "$root/firmware.bin",
		"$root/one", "$root/two", "$work/old", "$work/keep"] as $file) {
		if (is_link($file) || is_file($file)) {
			unlink($file);
		}
	}
	foreach (["$root/sub", $root, $work] as $dir) {
		rmdir($dir);
	}
}
