<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Andwatch\MonitorRuntime;
use FreeSense\Packages\Lldp\LldpRuntime;
use FreeSense\Packages\Softflowd\FlowRuntime;
use FreeSense\Packages\WireGuard\TunnelCatalog;
use FreeSense\Packages\WireGuard\WireGuardDevice;
use FreeSense\System\PrivateServiceState;

/* The Optional Packages read processes, sockets, BPF descriptors and interfaces through the typed system facts. */
require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
foreach (['FakeSystemFacts', 'FakeNetworkFacts', 'FakeProcessFacts', 'FakeSocketFacts'] as $fake) {
	require_once dirname(__DIR__, 2) . "/freesense/tests/$fake.php";
}
$packages = dirname(__DIR__);
require_once "$packages/net-mgmt/FreeSense-pkg-softflowd/files/usr/local/FreeSense/lib/Packages/Softflowd/FlowRuntime.php";
require_once "$packages/net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local/FreeSense/lib/Packages/Andwatch/MonitorRuntime.php";
foreach (['LldpProtocols', 'LldpLinks', 'LldpPolicy', 'LldpService', 'LldpRuntime'] as $class) {
	require_once "$packages/net-mgmt/FreeSense-pkg-lldpd/files/usr/local/FreeSense/lib/Packages/Lldp/$class.php";
}
require_once "$packages/net/FreeSense-pkg-WireGuard/files/usr/local/FreeSense/lib/Packages/WireGuard/TunnelCatalog.php";
require_once "$packages/net/FreeSense-pkg-WireGuard/files/usr/local/FreeSense/lib/Packages/WireGuard/WireGuardDevice.php";

function factsCheck(bool $ok, string $why): void {
	if (!$ok) {
		throw new LogicException($why);
	}
}

function factsRefuse(callable $operation): void {
	try {
		$operation();
	} catch (RuntimeException) {
		return;
	}
	throw new LogicException('Expected the system query failure to be refused.');
}

function bpfRow(int $pid, string $interface, string $flags, string $command): array {
	return ['pid' => $pid, 'interface' => $interface, 'flags' => $flags, 'received' => 5, 'dropped' => 0, 'matched' => 5, 'slen' => 0, 'hlen' => 0, 'command' => $command];
}

// softflowd: BPF owners decoded from the flag letters, control sockets from the UNIX socket list.
$network = new FakeNetworkFacts();
$network->bpf = [bpfRow(10, 'em1', '-i-s--l', 'softflowd'), bpfRow(11, 'em2', 'pi-o---', 'tcpdump'), bpfRow(12, 'em3', '-i-----', 'softflowd')];
$captures = FlowRuntime::captures($network);
factsCheck(count($captures) === 3 && $captures[0] === ['pid' => 10, 'command' => 'softflowd', 'interface' => 'em1', 'direction' => 'bidirectional', 'locked' => true]
	&& $captures[1]['direction'] === 'outgoing' && $captures[2]['direction'] === 'incoming' && $captures[2]['locked'] === false, 'BPF flag letters were not decoded.');
$network->bpf = [['pid' => 1, 'interface' => 'em1', 'flags' => 'short', 'command' => 'softflowd']];
factsRefuse(fn() => FlowRuntime::captures($network));
$network->fail = true;
factsRefuse(fn() => FlowRuntime::captures($network));
$network->fail = false;
$sockets = new FakeSocketFacts();
$sockets->sockets['unix'] = [FakeSocketFacts::unix('nobody', 'softflowd', 10, 5, '/var/run/freesense-softflowd/worker-1/control.sock'),
	FakeSocketFacts::unix('nobody', 'softflowd', 10, 6, '/var/run/freesense-softflowd/worker-1/control.sock', true)];
$listening = FlowRuntime::sockets($sockets);
factsCheck(count($listening) === 1 && $listening[0]['local'] === '/var/run/freesense-softflowd/worker-1/control.sock', 'Connected UNIX sockets were listed as listeners.');
$sockets->fail = true;
factsRefuse(fn() => FlowRuntime::sockets($sockets));

// ANDwatch: the ANDwatch descriptors with their capture options.
$network->bpf = [bpfRow(20, 'em0', '-i-s---', 'andwatchd'), bpfRow(21, 'em0', 'pi-s---', 'andwatchd'), bpfRow(22, 'em1', '-i-s---', 'softflowd')];
$monitors = MonitorRuntime::captureDevices($network);
factsCheck(count($monitors) === 2 && $monitors[0] === ['process' => 'andwatchd', 'pid' => 20, 'interface-name' => 'em0', 'immediate' => true,
	'promiscuous' => false, 'direction' => 'bidirectional']
	&& $monitors[1]['promiscuous'] === true, 'ANDwatch BPF descriptors were not selected or decoded.');
$network->fail = true;
factsRefuse(fn() => MonitorRuntime::captureDevices($network));

// LLDP: same-prison instances, the unprivileged worker and the control socket owner.
$processes = new FakeProcessFacts();
$processes->process(getmypid(), 'php', ['jid' => 3])->process(100, 'lldpd', ['jid' => 3, 'user' => 'root'])
	->process(101, 'lldpd', ['jid' => 3, 'user' => '_lldpd', 'ppid' => 100, 'path' => '/usr/local/sbin/lldpd'])->process(200, 'lldpd', ['jid' => 4]);
$runtime = new LldpRuntime($processes, $sockets);
$call = static fn(string $method, mixed ...$arguments): mixed => (new ReflectionMethod(LldpRuntime::class, $method))->invoke($runtime, ...$arguments);
factsCheck($call('sameJailInstances') === [100, 101], 'LLDP instances of another jail were counted.');
factsCheck($call('worker', 100) === 101 && $call('worker', 101) === null, 'The LLDP worker was not resolved from its parent.');
$processes->process(102, 'lldpd', ['jid' => 3, 'user' => '_lldpd', 'ppid' => 100, 'path' => '/usr/local/sbin/lldpd']);
factsCheck($call('worker', 100) === null, 'An ambiguous LLDP worker was accepted.');
$processes->processes = array_values(array_filter($processes->processes, static fn(array $row): bool => $row['pid'] !== 102));
$processes->processes[2]['path'] = '/tmp/lldpd';
factsCheck($call('worker', 100) === null, 'An LLDP worker with a foreign executable was accepted.');
$processes->fail = true;
factsRefuse(fn() => $call('sameJailInstances'));
$processes->fail = false;
$sockets->fail = false;
$sockets->sockets['unix'] = [FakeSocketFacts::unix('_lldpd', 'lldpd', 101, 4, '/var/run/freesense-lldpd/control.socket'),
	FakeSocketFacts::unix('_lldpd', 'lldpd', 101, 5, '/var/run/freesense-lldpd/control.socket', true), FakeSocketFacts::unix('root', 'other', 9, 3, '/var/run/other.sock')];
factsCheck(count($call('listeners')) === 1, 'The LLDP control socket listeners were not selected by path.');

// WireGuard: the clone exists when the interface list names it.
$directory = realpath(sys_get_temp_dir()) . '/fs-wg-facts-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$facts = new FakeSystemFacts();
	$device = new WireGuardDevice(new PrivateServiceState($directory), $facts);
	$facts->interfaceRows = [['name' => 'em0'], ['name' => 'lo0']];
	factsCheck(!$device->present(), 'An absent WireGuard device was reported present.');
	$facts->interfaceRows[] = ['name' => TunnelCatalog::DEVICE];
	factsCheck($device->present(), 'The WireGuard device was not found in the interface list.');
	$index = new ReflectionMethod($device, 'index');
	$marked = new ReflectionMethod($device, 'marked');
	try {
		$index->invoke($device);
		throw new LogicException('An interface without an index was accepted.');
	} catch (RuntimeException) {
	}
	factsCheck(!$marked->invoke($device, str_repeat('a', 32)), 'An unmarked interface was reported as owned.');
	$facts->interfaceRows = [['name' => TunnelCatalog::DEVICE, 'index' => 7, 'description' => 'FreeSense WireGuard ' . str_repeat('a', 32), 'drivername' => 'wg0']];
	factsCheck($index->invoke($device) === 7 && $marked->invoke($device, str_repeat('a', 32)), 'The owned WireGuard interface was not recognised.');
	factsCheck(!$marked->invoke($device, str_repeat('b', 32)), 'A foreign marker was accepted.');
	$facts->interfaceRows[0]['drivername'] = 'epair0';
	factsCheck(!$marked->invoke($device, str_repeat('a', 32)), 'A renamed foreign interface was accepted as WireGuard.');
} finally {
	@unlink($directory . '/service.lock');
	@rmdir($directory);
}

echo "Optional Package process, socket, BPF and interface reads follow the typed system facts.\n";
