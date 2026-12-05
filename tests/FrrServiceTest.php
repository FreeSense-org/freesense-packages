<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Frr\{Editor,Service,StatusPage,Store};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
foreach (glob(dirname(__DIR__) . '/net/FreeSense-pkg-frr/files/usr/local/FreeSense/lib/Packages/Frr/{Service,Store,Context,Raw,Renderer,Spec,Editor,Rules,StatusPage}.php', GLOB_BRACE) as $file) {
	require_once $file;
}

$doc = new DOMDocument();
$doc->loadXML('<freesense><installedpackages><frr><config><enable>on</enable></config></frr><frrglobalraw><config><row>'
	. '<tcpsigsrc>192.0.2.1</tcpsigsrc><tcpsigdst>192.0.2.2</tcpsigdst><tcpsigpw>sample</tcpsigpw>'
	. '</row></config></frrglobalraw></installedpackages></freesense>');
$visible = Store::visible($doc, 'raw');
if ($visible['row'][0]['tcpsigpw'] !== Store::MASK) throw new LogicException('A stored peer key was disclosed.');
Editor::saveRecord($doc, 'raw', $visible);
if (Store::read($doc, 'raw')['row'][0]['tcpsigpw'] !== 'sample') throw new LogicException('Retaining a masked key failed.');
$visible['row'][0]['tcpsigdst'] = '192.0.2.3';
try {
	Editor::saveRecord($doc, 'raw', $visible);
	throw new LogicException('A masked key moved to a different peer.');
} catch (InvalidField) {
}
if (StatusPage::configurationSummary("router bgp 65000\n neighbor 192.0.2.2 remote-as 65100\n password sample\n vendor-specific sample")
	!== "router bgp 65000\n neighbor 192.0.2.2 remote-as 65100") throw new LogicException('Status configuration disclosure.');
$import = new DOMDocument();
$import->loadXML('<freesense><installedpackages><frrbfdprofiles><config><extra>opaque</extra></config>'
	. '<config><name>first</name><extra>one</extra></config><config><name>second</name><extra>two</extra></config>'
	. '</frrbfdprofiles></installedpackages></freesense>');
Editor::saveEntry($import, 'bfdProfiles', ['id' => 1, 'name' => 'second', 'descr' => 'new']);
Editor::removeEntry($import, 'bfdProfiles', 0);
if ($import->getElementsByTagName('config')->length !== 2 || $import->getElementsByTagName('extra')->item(0)->textContent !== 'opaque'
	|| $import->getElementsByTagName('extra')->item(1)->textContent !== 'two' || $import->getElementsByTagName('descr')->item(0)->textContent !== 'new') {
	throw new LogicException('An FRR list edit changed unrelated imported data.');
}
$dir = sys_get_temp_dir() . '/frr-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$commands = [];
	$run = static function (array $argv) use (&$commands, $dir): int {
		$commands[] = $argv;
		if ($argv[0] === '/sbin/setkey') {
			if ($argv[2] !== $dir . '/keys/add.conf' || (fileperms($argv[2]) & 0777) !== 0600 || fileowner($argv[2]) !== 0) {
				throw new LogicException('Key material must be root-only.');
			}
			return 0;
		}
		return 1;
	};
	$service = new Service($dir . '/etc', $dir . '/rc/frr', $run, keyDirectory: $dir . '/keys');
	try {
		$service->apply($doc);
		throw new LogicException('Restart failure must reach the caller.');
	} catch (RuntimeException $error) {
		if ($error->getMessage() !== 'An FRR service operation failed.') throw $error;
	}
	if (count($commands) !== 2 || is_file($dir . '/keys/add.conf') || fileowner($dir . '/rc/frr') !== 0 || (fileperms($dir . '/rc/frr') & 0022) !== 0) {
		throw new LogicException('FRR service file protections failed.');
	}
	$doc->getElementsByTagName('tcpsigsrc')->item(0)->textContent = 'invalid address';
	try {
		$service->apply($doc);
		throw new LogicException('Invalid imported peer address was accepted.');
	} catch (InvalidField) {
		if (count($commands) !== 2) throw new LogicException('Invalid import reached a service operation.');
	}
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($dir);
}
echo "FRR service checks passed.\n";
