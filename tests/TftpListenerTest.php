<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Tftp\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/ftp/FreeSense-pkg-tftpd/files/usr/local/FreeSense/lib/Packages/Tftp';
foreach (['ListenerPolicy', 'ListenerProcess', 'ListenerService', 'Settings'] as $name) {
	require_once "$lib/$name.php";
}
function checkTftp(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function rejectTftp(string $type, Closure $run, ?string $field = null): void {
	try {
		$run();
	} catch (Throwable $error) {
		if ($error instanceof $type && ($field === null || ($error instanceof InvalidField && $error->field === $field))) {
			return;
		}
		throw $error;
	}
	throw new RuntimeException('An invalid TFTP operation succeeded.');
}
$dir = realpath(sys_get_temp_dir()) . '/fs-tftp-listener-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces/><installedpackages><other>retain</other></installedpackages></freesense>');
	$local = ['127.0.0.1', '192.0.2.7', '::1'];
	$page = new Settings($store, static function () use (&$local): array { return $local; });
	$save = fn(array $input): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $input, $doc));
	$before = $page->values();
	checkTftp(!$before['enabled'] && $before['address'] === '127.0.0.1' && $before['blockSize'] === 512 && !$before['logging'], 'Wrong TFTP defaults.');
	foreach (['0.0.0.0', 'ff02::1', '::ffff:127.0.0.1', 'fe80::123', 'example.test', '192.0.2.200'] as $address) {
		rejectTftp(InvalidField::class, fn() => $save(['enabled' => true, 'address' => $address] + $before), 'address');
	}
	foreach ([511, 65465, '1468'] as $size) {
		rejectTftp(InvalidField::class, fn() => $save(['blockSize' => $size] + $before), 'blockSize');
	}
	rejectTftp(InvalidArgumentException::class, fn() => $save(['extraFlags' => '-c'] + $before));
	$first = $save(['enabled' => true, 'address' => '192.0.2.7', 'blockSize' => 65464, 'logging' => true] + $before);
	checkTftp($first === $page->values() && str_contains($store->read(), '<other>retain</other>'), 'TFTP state did not round-trip.');
	rejectTftp(DomainException::class, fn() => $save($before));
	$local = ['::1'];
	$disabled = $save(['enabled' => false] + $first);
	checkTftp(!$disabled['enabled'] && $disabled['address'] === '192.0.2.7', 'An unavailable address prevented disable.');
	$ipv6 = $save(['enabled' => true, 'address' => '0:0:0:0:0:0:0:1'] + $disabled);
	checkTftp($ipv6['address'] === '::1' && $ipv6 === $page->values(), 'Equivalent IPv6 address was not recognized.');
	$store->update(static fn(string $xml): string => str_replace('<other>retain', '<other>changed', $xml));
	checkTftp($ipv6 === $page->values(), 'An unrelated setting invalidated this revision.');
	$store->update(static fn(string $xml): string => str_replace('<listener ', '<listener arbitrary="wrong" ', $xml));
	rejectTftp(InvalidArgumentException::class, $page->values(...));
	echo "TFTP explicit local address, IPv4/IPv6, block bounds, disable, stale revision and isolated settings passed.\n";
} finally {
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
