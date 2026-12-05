<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Notifications\Severity;
use FreeSense\Packages\Fleet\{ActivityLog, ControllerAlerts, ControllerVault};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name, $prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name, strlen($prefix)).'.php';
});
function altCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
$dir = sys_get_temp_dir().'/fs-fleet-alerts-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$vault = new ControllerVault($dir.'/config');
	$alerts = new ControllerAlerts($vault);
	$settings = fn(): array => $vault->inspect(static fn(array $db): array => ControllerAlerts::settings($db));
	$all = array_keys(ControllerAlerts::EVENTS);
	altCheck(ControllerAlerts::classify('Connection lost', true) === 'offline' && ControllerAlerts::classify('Connection recovered', false) === 'online'
		&& ControllerAlerts::classify('Backup collection', true) === 'backup_failed' && ControllerAlerts::classify('Group created', false) === null
		&& ControllerAlerts::classify('Time apply', true) === 'op_failed' && ControllerAlerts::classify('Controller copies synced', true) === 'copies', 'Events were classified wrongly.');
	altCheck($settings()['alertSubscriptions']['email'] === $all, 'A new controller does not offer every event on every channel.');
	try { $alerts->configure($settings()['alertRevision'], true, ['email' => ['bogus']]); throw new LogicException('Unknown event admitted.'); } catch (InvalidField) {}
	try { $alerts->configure($settings()['alertRevision'], true, null, 'loud'); throw new LogicException('Unknown severity admitted.'); } catch (InvalidField) {}
	try { $alerts->configure(str_repeat('0', 64), true); throw new LogicException('Stale revision admitted.'); } catch (DomainException) {}
	$alerts->configure($settings()['alertRevision'], true, ['email' => ['offline', 'report'], 'telegram' => ['offline', 'op_failed'], 'webhook' => []], 'warning', true);
	$now = time();
	$vault->transaction(static function (array &$db): void {
		ActivityLog::record($db, 'Connection lost', 'Office', 'Unavailable');
		ActivityLog::record($db, 'Connection recovered', 'Office');
		ActivityLog::record($db, 'Time apply', 'Office', 'Refused', 'Clocks');
		ActivityLog::record($db, 'Backup collection', 'Office', 'Unavailable');
	});
	$sent = [];
	$send = static function (Severity $severity, string $subject, string $body, string $source, string $url, bool $local, ?array $channels) use (&$sent): void {
		$sent[] = [$severity, $subject, $body, $channels];
	};
	$guard = 0;
	while ($alerts->deliver($now, $send) && ++$guard < 10) $vault->transaction(static function (array &$db): void {});
	altCheck(count($sent) === 2, 'Only subscribed events above the lowest severity should be sent.');
	[$offline, $failed] = $sent;
	altCheck($offline[0] === Severity::Critical && $offline[3] === ['email', 'telegram'] && $failed[0] === Severity::Warning && $failed[3] === ['telegram'], 'Severity or channel routing was wrong.');
	altCheck(!str_contains(json_encode($sent), 'Office') && !str_contains(json_encode($sent), 'Clocks'), 'Inventory names left the controller.');
	// The daily report goes only to the channels that subscribe, once a day, and carries counts only.
	$sent = [];
	altCheck($alerts->deliver($now + 86401, $send) && count($sent) === 1 && $sent[0][1] === 'Fleet: Daily report' && $sent[0][3] === ['email']
		&& str_contains($sent[0][2], 'needing attention') && !str_contains($sent[0][2], 'Office'), 'The daily report was not sent correctly.');
	altCheck(!$alerts->deliver($now + 86402, $send), 'The daily report repeated.');
	$alerts->configure($settings()['alertRevision'], false);
	altCheck($vault->inspect(static fn(array $db): bool => !isset($db['alertQueue'])), 'Disabling left queued alerts.');
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
echo "Fleet alert subscriptions: classification, severity floor, per-channel routing, daily report and privacy passed.\n";
