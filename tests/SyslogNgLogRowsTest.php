<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\SyslogNg\LogRows;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__) . '/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg/LogRows.php';

function checkRows(bool $condition): void {
	if (!$condition) throw new RuntimeException('Unexpected Syslog-ng log viewer rows.');
}

$raw = "missing prefix\nfirst (...)\r\nsecond marker\nthird MARKER\nunfinished";
$filtered = LogRows::select($raw, false, 'marker', false, 10);
checkRows($filtered === ['rows' => ['third MARKER', 'second marker'], 'partial' => true, 'reasons' => []]);
$inverse = LogRows::select($raw, false, 'marker', true, 10);
checkRows($inverse['rows'] === ['first (...)']);
checkRows(LogRows::select($raw, false, '(...)', false, 10)['rows'] === ['first (...)']);
checkRows(LogRows::select("A\x00B\x1bC\xffD\tE\n", true, '', false, 10)['rows'] === ["ABC\u{fffd}D\tE"]);
$large = LogRows::select("first\n" . str_repeat('x', 8193) . "\nlast\n", true, '', false, 1);
checkRows($large === ['rows' => ['last'], 'partial' => false, 'reasons' => ['line_size', 'rows']]);
$bounded = LogRows::select(str_repeat(str_repeat('x', 8192) . "\n", 100), true, '', false, 500);
checkRows($bounded['reasons'] === ['response'] && strlen(json_encode($bounded['rows'], JSON_THROW_ON_ERROR)) <= 262144);
foreach ([[str_repeat('x', LogRows::MAX_INPUT + 1), true, '', false, 1], ['', true, '', true, 1], ['', true, '', false, 501]] as $args) {
	try {
		LogRows::select(...$args);
		throw new RuntimeException('An out-of-bounds log query was accepted.');
	} catch (InvalidArgumentException) {}
}
echo "Bounded Syslog-ng log rows, literal and inverse filters, incomplete lines and invalid text passed.\n";

require dirname(__DIR__) . '/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg/LogSnapshot.php';
$log = tempnam(sys_get_temp_dir(), 'fs-log-view-');
$moved = $log . '.rotated';
try {
	file_put_contents($log, "first\nsecond\n");
	chmod($log, 0600);
	$stat = lstat($log);
	$approved = ['path' => $log, 'device' => $stat['dev'], 'inode' => $stat['ino'],
		'uid' => $stat['uid'], 'gid' => $stat['gid'], 'mode' => 0600];
	$read = static fn(): array => FreeSense\Packages\SyslogNg\LogSnapshot::read($approved, '', false, 10);
	checkRows($read()['rows'] === ['second','first']);
	file_put_contents($log, "new\n", FILE_APPEND);
	checkRows($read()['rows'][0] === 'new');
	rename($log, $moved);
	foreach (['symbolic', 'hard', 'replacement'] as $kind) {
		match ($kind) {
			'symbolic' => symlink($moved, $log),
			'hard' => link($moved, $log),
			'replacement' => file_put_contents($log, "replacement\n"),
		};
		$rejected = false;
		try { $read(); } catch (RuntimeException) { $rejected = true; }
		checkRows($rejected);
		unlink($log);
	}
} finally {
	if (is_file($log) || is_link($log)) unlink($log);
	if (is_file($moved)) unlink($moved);
}
echo "The approved inode accepts appends and refuses links and replaced files.\n";

$port = dirname(__DIR__) . '/sysutils/FreeSense-pkg-syslog-ng/files/usr/local';
require $port . '/FreeSense/lib/Packages/SyslogNg/LogViewer.php';
$registration = \FreeSense\Http\Packages\PackageRegistration::installed($port)['syslog-ng-log'];
checkRows($registration->commands === []);
checkRows($registration->query('filter=notice&mode=exclude&limit=15') === ['filter'=>'notice','mode'=>'exclude','limit'=>15]);
foreach (['limit=501','limit=5&limit=6','file=%2Fvar%2Flog%2Fmessages','mode=regex'] as $query) {
	$accepted = true;
	try { $registration->query($query); } catch (InvalidArgumentException) { $accepted = false; }
	checkRows(!$accepted);
}
$provider = new FreeSense\Packages\SyslogNg\LogViewer(static fn(): ?array => null);
checkRows($provider->values() === ['state'=>'unavailable','rows'=>[],'partial'=>false,'reasons'=>[]]);
try {
	$provider->queryValues(['mode'=>'exclude']);
	throw new RuntimeException('An empty exclude query was accepted.');
} catch (FreeSense\Validation\InvalidField $error) {
	checkRows($error->field === 'filter');
}
$failed = new FreeSense\Packages\SyslogNg\LogViewer(static fn() => throw new RuntimeException('/private/service/path'));
try {
	$failed->values();
	throw new RuntimeException('The provider hid an unavailable approved file.');
} catch (FreeSense\Http\FormError $error) {
	checkRows($error->status === 503 && !str_contains($error->getMessage(),'/private/'));
}
echo "Read-only package registration, query validation and unavailable-state handling passed.\n";

