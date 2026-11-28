<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\{FileAttachment,FormError,ManagementResponse};
use FreeSense\Packages\Tftp\FileManager;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$library = dirname(__DIR__) . '/ftp/FreeSense-pkg-tftpd/files/usr/local/FreeSense/lib/Packages/Tftp/';
foreach (['UploadBatch', 'FileBackup', 'FileManager'] as $class) require $library . $class . '.php';

function check(bool $result, string $message): void {
	if (!$result) throw new RuntimeException($message);
}

$work = realpath(sys_get_temp_dir()) . '/fs-tftp-download-' . bin2hex(random_bytes(12));
mkdir($work, 0700);
$root = $work . '/boot';
mkdir($root, 0755);
$manager = new FileManager($root, backupDirectory: $work . '/backup');
try {
	file_put_contents("$root/0", "original\0\xff");
	chmod("$root/0", 0644);
	$first = $manager->download('0');
	check($first?->filename === '0', 'A numeric filename was not preserved.');
	$response = ManagementResponse::attachment($first);
	try {
		$response->packet();
		throw new RuntimeException('A local attachment was accepted by the protected management packet transport.');
	} catch (LogicException) {}
	file_put_contents("$root/next", 'replacement');
	rename("$root/next", "$root/0");
	ob_start();
	$response->send(cgi:true);
	[$headers,$data] = explode("\r\n\r\n", ob_get_clean(), 2);
	check($data === "original\0\xff" && str_contains($headers, 'Content-Length: 10')
		&& str_contains($headers, 'Content-Disposition: attachment; filename="0"'), 'Replacement changed a transfer already opened.');

	$outside = "$work/outside";
	file_put_contents($outside, 'external');
	symlink($outside, "$root/link");
	link($outside, "$root/hard");
	mkdir("$root/folder");
	file_put_contents("$root/private", 'private');
	chmod("$root/private", 0600);
	file_put_contents("$root/unsafe", 'writable');
	chmod("$root/unsafe", 0666);
	file_put_contents("$root/foreign", 'foreign');
	chown("$root/foreign", 12345);
	foreach (['../outside', "$work/outside", "0\r\nInjected", '.hidden', 'link', 'hard', 'folder', 'private', 'unsafe', 'foreign', str_repeat('z',129)] as $invalid) {
		check($manager->download($invalid) === null, 'Unexpected file was downloadable.');
	}

	// Force the writer through a tiny digest-only buffer, including the exact 64 MiB limit.
	$stream = fopen("$root/large", 'w+b');
	ftruncate($stream, FileAttachment::MAX_BYTES + 1);
	chmod("$root/large", 0644);
	try {
		$manager->download('large');
		throw new RuntimeException('An oversized file was downloadable.');
	} catch (FormError $error) {
		check($error->status === 413, 'Incorrect size-limit refusal.');
	}
	ftruncate($stream, FileAttachment::MAX_BYTES);
	$expected = hash_file('sha256', "$root/large");
	$large = $manager->download('large');
	fseek($stream, 0, SEEK_END);
	fwrite($stream, 'after-open');
	fclose($stream);
	$hash = hash_init('sha256');
	$total = 0;
	memory_reset_peak_usage();
	$baseline = memory_get_usage(true);
	ob_start(static function (string $chunk) use ($hash, &$total): string {
		hash_update($hash, $chunk);
		$total += strlen($chunk);
		return '';
	}, 16384);
	$large->send();
	ob_end_flush();
	$extra = memory_get_peak_usage(true) - $baseline;
	check($total === FileAttachment::MAX_BYTES && hash_final($hash) === $expected, 'Bounded stream length or checksum changed.');
	check($extra < 4194304, 'Serving the attachment allocated more than four MiB of PHP heap.');
	echo "TFTP file identity, bounded streaming, binary contents, ownership and restricted locality passed ($total bytes, $extra additional PHP heap bytes).\n";
} finally {
	foreach (['0','link','hard','private','unsafe','foreign','large'] as $name) {
		if (is_link("$root/$name") || is_file("$root/$name")) unlink("$root/$name");
	}
	if (is_dir("$root/folder")) rmdir("$root/folder");
	if (is_file("$work/outside")) unlink("$work/outside");
	rmdir($root);
	rmdir($work);
}
