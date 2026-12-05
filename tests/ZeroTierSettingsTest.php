<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\ZeroTier\PeersPage;
use FreeSense\Packages\ZeroTier\Settings;
use FreeSense\Packages\ZeroTier\ZeroTierCli;
use FreeSense\Packages\ZeroTier\ZeroTierPolicy;
use FreeSense\Packages\ZeroTier\ZeroTierService;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$port = dirname(__DIR__) . '/net/FreeSense-pkg-ZeroTier/files/usr/local';
foreach (['ZeroTierCli', 'ZeroTierPolicy', 'ZeroTierService', 'Settings', 'PeersPage'] as $class) {
	require "$port/FreeSense/lib/Packages/ZeroTier/$class.php";
}

function checkZt(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusesZt(Closure $run, string $error, ?string $field = null): void {
	try {
		$run();
	} catch (Throwable $caught) {
		if ($caught instanceof $error && ($field === null || ($caught instanceof InvalidField && $caught->field === $field))) {
			return;
		}
		throw $caught;
	}
	throw new RuntimeException('An invalid ZeroTier request was accepted.');
}

$network = '8056c2e21c000001';
$log = [];
$networks = [['nwid' => $network, 'name' => 'Lab', 'status' => 'OK', 'type' => 'PRIVATE', 'portDeviceName' => 'zt0', 'mac' => '5a:00:00:00:00:01',
	'assignedAddresses' => ['10.147.17.5/24'], 'routes' => [['target' => '10.147.17.0/24'], ['target' => '10.9.0.0/16', 'via' => '10.147.17.1']],
	'allowManaged' => true, 'allowGlobal' => false, 'allowDefault' => false, 'allowDNS' => true]];
$running = true;
$run = static function (array $argv) use (&$log, &$networks, &$running): CommandOutput {
	$log[] = implode(' ', array_slice($argv, 1));
	return match (true) {
		$argv[0] === '/usr/sbin/service' => new CommandOutput($argv[2] === 'onestatus' ? ($running ? 0 : 1) : 0, ''),
		$argv[1] === '-j' && $argv[2] === 'info' => new CommandOutput(0, json_encode(['address' => '0123456789', 'online' => true, 'version' => '1.16.0'])),
		$argv[1] === '-j' && $argv[2] === 'listnetworks' => new CommandOutput(0, json_encode($networks)),
		$argv[1] === '-j' && $argv[2] === 'listpeers' => new CommandOutput(0, json_encode([['address' => 'aabbccddee', 'role' => 'LEAF', 'latency' => 31,
			'paths' => [['address' => '192.0.2.9/9993', 'preferred' => true], ['address' => 5]]], 'junk'])),
		default => new CommandOutput(0, ''),
	};
};
$dir = sys_get_temp_dir() . '/freesense-zerotier-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><installedpackages><other>keep</other></installedpackages></freesense>');
	$page = new Settings($store, new ZeroTierCli($run), new ZeroTierService($run));
	$first = $page->values();
	checkZt($first['enabled'] === true && $first['available'] && $first['online'] && $first['address'] === '0123456789', 'A 1.2 configuration without a section runs ZeroTier.');
	checkZt($first['networks'][0]['routes'] === ['10.147.17.0/24', '10.9.0.0/16 via 10.147.17.1'] && $first['networks'][0]['allowDNS'] === true
		&& $first['networks'][0]['allowGlobal'] === false, 'Network rows carry routes and consent.');
	$edit = static fn(string $operation, array $fields) => $store->editDocument(fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));

	refusesZt(fn() => $edit('save', ['revision' => str_repeat('0', 64), 'enabled' => false]), DomainException::class);
	refusesZt(fn() => $edit('save', ['revision' => $first['revision'], 'enabled' => 'no']), InvalidArgumentException::class);
	refusesZt(fn() => $edit('join', ['network' => 'XYZ']), InvalidField::class, 'network');
	refusesZt(fn() => $edit('join', ['network' => '8056c2e21c00000']), InvalidField::class, 'network');
	refusesZt(fn() => $edit('consent', ['network' => '8056c2e21c000002', 'allowManaged' => true]), InvalidField::class, 'network');
	refusesZt(fn() => $edit('bogus', []), InvalidArgumentException::class);
	checkZt($log === ['-j info', '-j listnetworks'] || !in_array('join 8056c2e21c00000', $log, true), 'A refused request runs no command.');

	$edit('join', ['network' => strtoupper($network)]);
	checkZt(in_array("join $network", $log, true), 'Join normalizes the network ID.');
	$edit('consent', ['network' => $network, 'allowManaged' => true, 'allowGlobal' => true]);
	foreach (["set $network allowManaged=1", "set $network allowGlobal=1", "set $network allowDefault=0", "set $network allowDNS=0"] as $line) {
		checkZt(in_array($line, $log, true), "Consent runs: $line");
	}
	$edit('leave', ['network' => $network]);
	checkZt(in_array("leave $network", $log, true), 'Leave runs.');

	$before = $store->read();
	$saved = $edit('save', ['revision' => $first['revision'], 'enabled' => false]);
	checkZt($saved['enabled'] === false && !$page->values()['enabled'] && $page->values()['networks'] === [] && $page->serviceState() === 'disabled', 'Disable is saved.');
	checkZt(str_contains($store->read(), '<other>keep</other>') && str_contains($store->read(), '<enable></enable>') || str_contains($store->read(), '<enable/>'),
		'Saving leaves unrelated sections and records the flag.');
	refusesZt(fn() => $edit('join', ['network' => $network]), DomainException::class);
	$log = [];
	$edit('apply', ['revision' => $saved['revision']]);
	checkZt(in_array('zerotier onestop', $log, true), 'Apply stops a running service when disabled.');
	$store->save($before);
	$running = false;
	$log = [];
	$edit('apply', ['revision' => $first['revision']]);
	checkZt(in_array('zerotier onestart', $log, true), 'Apply starts a stopped service when enabled.');
	checkZt($page->serviceState() === 'running', 'Service state reads running.');

	$peers = (new PeersPage($store, new ZeroTierCli($run)))->values();
	checkZt($peers['available'] && count($peers['peers']) === 1 && $peers['peers'][0]['paths'] === [['address' => '192.0.2.9/9993', 'preferred' => true]]
		&& $peers['peers'][0]['latency'] === 31, 'Peers keep only well-formed paths.');
	$failing = new Settings($store, new ZeroTierCli(static fn(array $argv): CommandOutput => new CommandOutput(1, '')));
	checkZt($failing->values()['available'] === false && $failing->serviceState() === 'stopped', 'A silent daemon is reported as not running.');

	// 1.2 explicit configuration: the flag element decides.
	$doc = ConfigurationDocumentFixture::parse('<freesense format="2.0"><installedpackages><zerotier><config><enable/></config></zerotier></installedpackages></freesense>');
	checkZt(ZeroTierPolicy::fromDocument($doc)->enabled === false, 'An empty enable flag means disabled.');
	$registration = PackageRegistration::installed($port);
	checkZt(isset($registration['zerotier'], $registration['zerotier-peers']) && $registration['zerotier']->menu === 'VPN'
		&& $registration['zerotier-peers']->menuGroup === 'vpn' && array_keys($registration['zerotier']->commands)
		=== ['package.zerotier.save', 'package.zerotier.apply', 'package.zerotier.join', 'package.zerotier.leave', 'package.zerotier.consent'], 'Both manifests register.');
} finally {
	foreach (glob($dir . '/*') ?: [] as $file) {
		is_dir($file) ? array_map('unlink', glob($file . '/*') ?: []) + [@rmdir($file)] : @unlink($file);
	}
	@rmdir($dir);
}
echo "ZeroTier settings, consent, peers and registration verified.\n";

final class ConfigurationDocumentFixture {
	public static function parse(string $xml): DOMDocument {
		$doc = new DOMDocument();
		$doc->loadXML($xml);
		return $doc;
	}
}
