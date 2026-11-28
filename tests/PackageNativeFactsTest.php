<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Bind\BindPolicy;
use FreeSense\Packages\Bind\BindSockets;
use FreeSense\Packages\Fleet\NodeEnrollment;
use FreeSense\Packages\NodeExporter\ExporterService;
use FreeSense\Packages\Nut\UpsService;
use FreeSense\Packages\SyslogNg\SyslogPolicy;
use FreeSense\Packages\SyslogNg\SyslogRuntime;
use FreeSense\Packages\Telegraf\TelegrafRuntime;
use FreeSense\Packages\Tftp\ListenerPolicy;
use FreeSense\Packages\Tftp\ListenerProcess;
use FreeSense\Packages\UdpRelay\RelayService;

/* Optional Packages read sockets, processes and kernel values through the System's typed facts, not through sockstat, pgrep, procstat, sysctl or kenv. */
require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
foreach (['FakeSocketFacts', 'FakeProcessFacts', 'FakeSystemFacts'] as $fake) {
	require dirname(__DIR__, 2) . "/freesense/tests/$fake.php";
}
$packages = dirname(__DIR__);
$lib = static fn(string $directory, string ...$names): null => array_map(static fn(string $name) => require_once "$directory/$name.php", $names) ? null : null;
$root = '/files/usr/local/FreeSense/lib/Packages';
$lib("$packages/dns/FreeSense-pkg-bind$root/Bind", 'BindPolicy', 'BindSockets');
$lib("$packages/ftp/FreeSense-pkg-tftpd$root/Tftp", 'ListenerPolicy', 'ListenerProcess');
$lib("$packages/net/FreeSense-pkg-udpbroadcastrelay$root/UdpRelay", 'RelayCatalog', 'RelaySlot', 'RelayService');
$lib("$packages/net-mgmt/FreeSense-pkg-Telegraf$root/Telegraf", 'TelegrafPolicy', 'TelegrafConfiguration', 'TelegrafCredentials', 'TelegrafWriter', 'TelegrafRuntime');
$lib("$packages/sysutils/FreeSense-pkg-syslog-ng$root/SyslogNg", 'SyslogPolicy', 'SyslogConfiguration', 'SyslogRuntime');
$lib("$packages/sysutils/FreeSense-pkg-nut$root/Nut", 'UpsService');
$lib("$packages/sysutils/FreeSense-pkg-node_exporter$root/NodeExporter", 'ExporterPolicy', 'ExporterService');
$lib("$packages/sysutils/FreeSense-pkg-Fleet$root/Fleet", 'NodeEnrollment');

function checkNative(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusedNative(Closure $run, string $message): void {
	try {
		$run();
	} catch (RuntimeException | DomainException) {
		return;
	}
	throw new RuntimeException($message);
}
function privateCall(object|string $target, string $method, mixed ...$arguments): mixed {
	$reflection = new ReflectionMethod($target, $method);
	return $reflection->invoke(is_object($target) ? $target : null, ...$arguments);
}
/** A policy value object whose constructor is private: run the constructor on a bare instance, as the factories do. */
function constructedPolicy(string $class, mixed ...$arguments): object {
	$reflection = new ReflectionClass($class);
	$policy = $reflection->newInstanceWithoutConstructor();
	$reflection->getConstructor()->invoke($policy, ...$arguments);
	return $policy;
}
$row = FakeSocketFacts::row(...);
$unix = FakeSocketFacts::unix(...);

// BIND: both transports on every approved address, owned by named/bind; a foreign overlapping wildcard is refused before a change.
$policy = constructedPolicy(BindPolicy::class, ['port' => 53], [['family' => 'ipv4', 'address' => '192.0.2.1'], ['family' => 'ipv6', 'address' => '2001:db8::1']], [], [], []);
$bind = new FakeSocketFacts();
$named = static fn(string $proto, string $address, int $port = 53): array => $row('bind', 'named', 10, 5, $proto, $address, $port);
$bind->sockets = ['inet' => [$named('udp4', '192.0.2.1'), $named('tcp4', '192.0.2.1')], 'inet6' => [$named('udp6', '2001:db8::1'), $named('tcp6', '2001:db8::1')]];
checkNative(BindSockets::matches($policy, 10, false, $bind), 'BIND did not accept its four approved listeners.');
$bind->sockets['inet6'][] = $row('bind', 'named', 10, 9, 'tcp6', '::1', 953);
checkNative(!BindSockets::matches($policy, 10, false, $bind), 'BIND accepted an unapproved listener of its own process.');
array_pop($bind->sockets['inet6']);
$bind->sockets['inet'][] = $row('bind', 'named', 10, 9, 'udp4', '', 53);
checkNative(!BindSockets::matches($policy, 10, false, $bind), 'BIND accepted its own wildcard listener.');
array_pop($bind->sockets['inet']);
$bind->sockets['unix'] = [$unix('bind', 'named', 10, 7, '/var/run/named.sock')];
checkNative(!BindSockets::matches($policy, 10, false, $bind), 'BIND accepted a listening Unix socket.');
$bind->sockets['unix'] = [$unix('bind', 'named', 10, 7, '/var/run/named.sock', true)];
checkNative(BindSockets::matches($policy, 10, false, $bind), 'A connected Unix socket must not count as a listener.');
checkNative(!BindSockets::matches($policy, 11, false, $bind), 'BIND accepted a process that owns none of the listeners.');
$bind->sockets['unix'] = [];
$bind->sockets['inet'] = [$row('root', 'other', 20, 3, 'udp4', '', 53)];
refusedNative(static fn() => BindSockets::matches($policy, null, true, $bind), 'A foreign IPv4 wildcard was not refused.');
$bind->sockets = ['inet6' => [$row('root', 'other', 20, 3, 'udp6', '', 53)]];
refusedNative(static fn() => BindSockets::matches($policy, null, true, $bind), 'A foreign dual-stack wildcard was not refused.');
$bind->sockets = ['inet' => [$row('root', 'other', 20, 3, 'udp4', '192.0.2.99', 53)]];
checkNative(BindSockets::matches($policy, null, true, $bind), 'An unrelated listener blocked the preflight.');
$bind->fail = true;
refusedNative(static fn() => BindSockets::matches($policy, 10, false, $bind), 'A failed socket query was treated as success.');


// TFTP: the pidfile must be locked and name in.tftpd run by root, with the managed executable and arguments; listeners are checked per family.
$directory = realpath(sys_get_temp_dir()) . '/fs-native-facts-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$root = $directory . '/root';
	mkdir($root);
	$tftp = ListenerPolicy::fromFields(['enabled' => true, 'address' => '192.0.2.1', 'blockSize' => 512, 'logging' => false]);
	$binary = '/usr/libexec/in.tftpd';
	$processes = new FakeProcessFacts();
	$sockets = new FakeSocketFacts();
	$listener = new ListenerProcess($directory, $binary, $root, $processes, $sockets);
	$arguments = [$binary, ...$tftp->arguments($root, $directory . '/readonly.map')];
	$pidfile = $directory . '/child.pid';
	checkNative(privateCall($listener, 'pid') === null, 'A missing record is a stopped listener.');
	file_put_contents($pidfile, "30\n");
	file_put_contents($directory . '/active.json', json_encode($tftp->fields));
	$processes->process(30, 'in.tftpd', ['path' => $binary, 'args' => $arguments]);
	$processes->pidfiles[$pidfile] = ['pid' => 30, 'locked' => true, 'uid' => 0];
	checkNative(privateCall($listener, 'pid') === 30, 'The managed TFTP process was not recognised.');
	$processes->processes[0]['path'] = '/tmp/in.tftpd';
	refusedNative(static fn() => privateCall($listener, 'pid'), 'Another TFTP executable was accepted.');
	$processes->processes[0]['path'] = $binary;
	$processes->processes[0]['args'][] = '-x';
	refusedNative(static fn() => privateCall($listener, 'pid'), 'Different TFTP arguments were accepted.');
	$processes->processes[0]['args'] = $arguments;
	foreach ([['user', 'nobody'], ['comm', 'sh']] as [$field, $value]) {
		$previous = $processes->processes[0][$field];
		$processes->processes[0][$field] = $value;
		// A locked record held by a process that does not match is a foreign holder, never a stopped listener.
		$handle = fopen($pidfile, 'rb');
		flock($handle, LOCK_EX);
		try {
			refusedNative(static fn() => privateCall($listener, 'pid'), "A TFTP process with another $field was accepted.");
		} finally {
			fclose($handle);
		}
		$processes->processes[0][$field] = $previous;
	}
	$processes->pidfiles[$pidfile]['locked'] = false;
	checkNative(privateCall($listener, 'pid') === null, 'An unlocked record is a stopped listener.');

	$tftpSocket = static fn(string $user, int $pid, string $proto, string $address): array => $row($user, 'in.tftpd', $pid, 4, $proto, $address, 69);
	$sockets->sockets = ['inet' => [$tftpSocket('root', 30, 'udp4', '192.0.2.1')]];
	privateCall($listener, 'checkListeners', $tftp, 30);
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, null), 'An existing owner of the address was accepted before launch.');
	$sockets->sockets = ['inet' => [$tftpSocket('root', 30, 'udp4', '192.0.2.1'), $tftpSocket('root', 31, 'udp4', '')]];
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, 30), 'A foreign IPv4 wildcard on port 69 was accepted.');
	$sockets->sockets = ['inet' => [$tftpSocket('root', 30, 'udp4', '192.0.2.1')], 'inet6' => [$tftpSocket('root', 31, 'udp6', '')]];
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, 30), 'A foreign dual-stack wildcard on port 69 was accepted.');
	$sockets->sockets = ['inet' => [$tftpSocket('nobody', 30, 'udp4', '192.0.2.1')]];
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, 30), 'A listener owned by another user was accepted.');
	$sockets->sockets = ['inet' => [$tftpSocket('root', 30, 'udp4', '192.0.2.2')]];
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, 30), 'A listener on another address was accepted.');
	$sockets->sockets = ['inet' => [$tftpSocket('root', 31, 'udp4', '192.0.2.1')]];
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, 30), 'A missing listener was accepted.');
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, null), 'Another process on the requested address was accepted.');
	$sockets->sockets = ['inet' => [$tftpSocket('root', 31, 'udp4', '192.0.2.9')], 'inet6' => [$tftpSocket('root', 31, 'udp6', '2001:db8::1')]];
	privateCall($listener, 'checkListeners', $tftp, null);
	$sockets->fail = true;
	refusedNative(static fn() => privateCall($listener, 'checkListeners', $tftp, null), 'A failed socket query was treated as success.');
} finally {
	foreach (glob($directory . '/*') ?: [] as $leftover) {
		is_dir($leftover) ? rmdir($leftover) : unlink($leftover);
	}
	rmdir($directory);
}

// UDP relay: an IPv4 UDP listener on the instance port owned by the supervised process.
$relay = new FakeSocketFacts();
$relay->sockets = ['inet' => [$row('nobody', 'udpbroadcastrelay', 40, 3, 'udp4', '', 5000), $row('nobody', 'udpbroadcastrelay', 41, 3, 'udp4', '', 5001),
	$row('nobody', 'udpbroadcastrelay', 42, 3, 'tcp4', '', 5002), $row('nobody', 'udpbroadcastrelay', 43, 3, 'udp4', '', 5003, '192.0.2.1', 4000)]];
checkNative(privateCall(RelayService::class, 'listening', 40, 5000, $relay) && !privateCall(RelayService::class, 'listening', 40, 5001, $relay)
	&& !privateCall(RelayService::class, 'listening', 41, 5000, $relay) && !privateCall(RelayService::class, 'listening', 42, 5002, $relay)
	&& !privateCall(RelayService::class, 'listening', 43, 5003, $relay), 'The relay listener check misjudged a port, owner, protocol or connected socket.');
$relay->fail = true;
refusedNative(static fn() => privateCall(RelayService::class, 'listening', 40, 5000, $relay), 'A failed relay socket query was treated as success.');

// Telegraf: a closed worker owns no listening inet, inet6 or Unix socket.
$telegraf = new FakeSocketFacts();
checkNative(TelegrafRuntime::closed(50, $telegraf), 'A worker without sockets must count as closed.');
$telegraf->sockets = ['inet' => [$row('telegraf', 'telegraf', 50, 3, 'tcp4', '127.0.0.1', 9273, '192.0.2.5', 1234)]];
checkNative(TelegrafRuntime::closed(50, $telegraf), 'A connected client socket is not a listener.');
foreach (['inet' => $row('telegraf', 'telegraf', 50, 3, 'udp4', '', 8125), 'inet6' => $row('telegraf', 'telegraf', 50, 4, 'tcp6', '::1', 9273),
	'unix' => $unix('telegraf', 'telegraf', 50, 5, '/var/run/telegraf.sock')] as $family => $socket) {
	$telegraf->sockets = [$family => [$socket]];
	checkNative(!TelegrafRuntime::closed(50, $telegraf) && TelegrafRuntime::closed(51, $telegraf), "A listening $family socket must keep the worker open.");
}
$telegraf->fail = true;
refusedNative(static fn() => TelegrafRuntime::closed(50, $telegraf), 'A failed socket query was treated as closed.');

// Syslog-ng: approved listeners owned by root/syslog-ng, one control socket, and no foreign claim on the port.
$syslog = constructedPolicy(SyslogPolicy::class, ['protocol' => 'udp', 'port' => 514], [['address' => '192.0.2.1']]);
$control = SyslogRuntime::CONTROL;
$logs = new FakeSocketFacts();
$logs->sockets = ['inet' => [$row('root', 'syslog-ng', 60, 3, 'udp4', '192.0.2.1', 514)], 'unix' => [$unix('root', 'syslog-ng', 60, 4, $control)]];
checkNative(SyslogRuntime::sockets($syslog, 60, false, $logs), 'Syslog-ng did not accept its approved listener and control socket.');
checkNative(!SyslogRuntime::sockets($syslog, 61, false, $logs), 'Syslog-ng accepted a process that owns nothing.');
$logs->sockets['unix'] = [];
checkNative(!SyslogRuntime::sockets($syslog, 60, false, $logs), 'Syslog-ng accepted a missing control socket.');
$logs->sockets['unix'] = [$unix('root', 'syslog-ng', 60, 4, $control), $unix('root', 'syslog-ng', 60, 5, '/var/run/other')];
checkNative(!SyslogRuntime::sockets($syslog, 60, false, $logs), 'Syslog-ng accepted an extra listening Unix socket.');
$logs->sockets['unix'] = [$unix('root', 'syslog-ng', 61, 4, $control)];
checkNative(!SyslogRuntime::sockets($syslog, 60, false, $logs), 'A foreign owner of the control socket was accepted.');
$logs->sockets['unix'] = [$unix('root', 'syslog-ng', 60, 4, $control)];
$logs->sockets['inet'][] = $row('root', 'syslog-ng', 60, 6, 'udp4', '192.0.2.2', 514);
checkNative(!SyslogRuntime::sockets($syslog, 60, false, $logs), 'Syslog-ng accepted an unapproved address.');
$logs->sockets['inet'] = [$row('daemon', 'syslog-ng', 60, 3, 'udp4', '192.0.2.1', 514)];
checkNative(!SyslogRuntime::sockets($syslog, 60, false, $logs), 'Syslog-ng accepted another owner user.');
$logs->sockets = ['inet6' => [$row('root', 'other', 70, 3, 'udp6', '', 514)]];
refusedNative(static fn() => SyslogRuntime::sockets($syslog, null, true, $logs), 'A foreign dual-stack wildcard on the syslog port was accepted.');
$logs->sockets = ['inet' => [$row('root', 'other', 70, 3, 'tcp4', '', 514), $row('root', 'other', 70, 4, 'udp4', '192.0.2.8', 514)]];
checkNative(SyslogRuntime::sockets($syslog, null, true, $logs), 'Another transport or address blocked the syslog preflight.');
$logs->fail = true;
refusedNative(static fn() => SyslogRuntime::sockets($syslog, 60, false, $logs), 'A failed socket query was treated as success.');

// NUT: the local server listens on 127.0.0.1 (and optionally ::1) port 3493 only.
$nut = new FakeSocketFacts();
$server = static fn(string $proto, string $address): array => $row('nut', 'upsd', 80, 5, $proto, $address, 3493);
$nut->sockets = ['inet' => [$server('tcp4', '127.0.0.1')], 'inet6' => [$server('tcp6', '::1')]];
checkNative(privateCall(UpsService::class, 'localServer', 80, $nut), 'The loopback NUT server was refused.');
checkNative(!privateCall(UpsService::class, 'localServer', 81, $nut), 'A process without a listener counted as the NUT server.');
$nut->sockets = ['inet6' => [$server('tcp6', '::1')]];
checkNative(!privateCall(UpsService::class, 'localServer', 80, $nut), 'An IPv6-only listener satisfied the IPv4 requirement.');
foreach ([['inet', 'tcp4', '0.0.0.0'], ['inet', 'tcp4', ''], ['inet6', 'tcp6', ''], ['inet6', 'tcp6', '2001:db8::1']] as [$family, $proto, $address]) {
	$nut->sockets = ['inet' => [$server('tcp4', '127.0.0.1')], $family => [$server($proto, $address)]];
	checkNative(!privateCall(UpsService::class, 'localServer', 80, $nut), "A NUT listener on '$address' was accepted.");
}
$nut->sockets = ['inet' => [$server('tcp4', '127.0.0.1'), $row('nut', 'upsd', 80, 6, 'tcp4', '192.0.2.1', 8080)]];
checkNative(privateCall(UpsService::class, 'localServer', 80, $nut), 'A listener on another port must not affect the NUT server check.');

// node_exporter: the locked child.pid must name node_exporter run by nobody from the package executable; the loopback listener is exclusive.
$exporterDirectory = realpath(sys_get_temp_dir()) . '/fs-native-exporter-' . bin2hex(random_bytes(6));
$exporterProcesses = new FakeProcessFacts();
$exporterSockets = new FakeSocketFacts();
try {
	$exporter = new ExporterService($exporterDirectory, '/usr/local/bin/node_exporter', $exporterProcesses, $exporterSockets);
	$pidfile = $exporterDirectory . '/child.pid';
	checkNative(privateCall($exporter, 'pid') === null, 'A missing exporter record is a stopped exporter.');
	file_put_contents($pidfile, "90\n");
	$exporterProcesses->process(90, 'node_exporter', ['user' => 'nobody', 'path' => '/usr/local/bin/node_exporter']);
	$exporterProcesses->pidfiles[$pidfile] = ['pid' => 90, 'locked' => true, 'uid' => 0];
	checkNative(privateCall($exporter, 'pid') === 90, 'The managed exporter was not recognised.');
	$exporterProcesses->processes[0]['path'] = '/tmp/node_exporter';
	refusedNative(static fn() => privateCall($exporter, 'pid'), 'Another exporter executable was accepted.');
	$exporterProcesses->processes[0]['path'] = '/usr/local/bin/node_exporter';
	$exporterProcesses->processes[0]['user'] = 'root';
	checkNative(privateCall($exporter, 'pid') === null, 'A process of another user must not be taken for the exporter.');
	$exporterProcesses->processes[0]['user'] = 'nobody';
	$exporterProcesses->pidfiles[$pidfile]['locked'] = false;
	checkNative(privateCall($exporter, 'pid') === null, 'An unlocked exporter record is a stopped exporter.');
	$exporterProcesses->fail = true;
	$exporterProcesses->pidfiles[$pidfile]['locked'] = true;
	refusedNative(static fn() => privateCall($exporter, 'pid'), 'A failed process query was treated as a stopped exporter.');
} finally {
	foreach (glob($exporterDirectory . '/*') ?: [] as $leftover) {
		unlink($leftover);
	}
	@rmdir($exporterDirectory);
}

// Fleet enrollment: the serial comes from the kernel environment and an unset value is empty.
$doc = new DOMDocument();
$doc->loadXML('<freesense><system><hostname>fw</hostname></system></freesense>');
$system = new FakeSystemFacts();
$system->kenv['smbios.system.serial'] = " SN-1234 \n";
checkNative(privateCall(NodeEnrollment::class, 'inventory', $doc, $system)['serial'] === 'SN-1234', 'The SMBIOS serial was not read through the kernel environment.');
$system->kenv = [];
checkNative(privateCall(NodeEnrollment::class, 'inventory', $doc, $system)['serial'] === '', 'An unset serial must be empty.');

echo "Optional Packages native facts: BIND, TFTP, UDP relay, Telegraf, Syslog-ng, NUT, node_exporter and Fleet checks verified.\n";
