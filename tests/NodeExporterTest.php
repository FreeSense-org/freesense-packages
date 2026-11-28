<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\NodeExporter\ExporterService;
use FreeSense\Packages\NodeExporter\Settings;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__, 2) . '/freesense/tests/FakeSocketFacts.php';
$lib = dirname(__DIR__) . '/sysutils/FreeSense-pkg-node_exporter/files/usr/local/FreeSense/lib/Packages/NodeExporter';
foreach (['Settings', 'ExporterPolicy', 'ExporterService'] as $name) {
	require "$lib/$name.php";
}
if (($argv[1] ?? null) === '--transaction-worker') {
	$store = new ConfigurationStore($argv[2]);
	$page = new Settings($store);
	$fields = $page->values();
	$store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $fields, $doc));
	exit(0);
}
// FreeBSD can list one inherited socket for both the exporter and its caller during startup.
$row = static fn(string $user, string $command, int $pid, int $fd, string $address): array => FakeSocketFacts::row($user, $command, $pid, $fd, 'tcp4', $address, 19124);
$owned = $row('nobody', 'node_exporter', 123, 4, '127.0.0.1');
$foreign = $row('root', 'php', 456, 4, '127.0.0.1');
$unrelated = $row('root', 'php', 789, 8, '127.0.0.2');
foreach ([[[$owned], true], [[$owned, $unrelated], true], [[$owned, $foreign], false],
	[[$foreign, $owned], false], [[$foreign], false], [[], false]] as [$listing, $expected]) {
	if (ExporterService::ownsListener($listing, 123, 19124) !== $expected) {
		throw new RuntimeException('Exporter readiness requires exclusive ownership of the loopback listener.');
	}
}
$dir = realpath(sys_get_temp_dir()) . '/fs-exporter-test-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
function rejected(string $error, Closure $operation): void {
	try {
		$operation();
	} catch (Throwable $failure) {
		if ($failure instanceof $error) {
			return;
		}
		throw $failure;
	}
	throw new RuntimeException('An invalid exporter operation succeeded.');
}
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces/><installedpackages><other>keep</other></installedpackages></freesense>');
	$page = new Settings($store);
	$save = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $fields, $doc));
	$first = $page->values();
	if ($first['port'] !== 9100 || $first['enabled'] || $first['collectors'] !== ['cpu', 'time']) {
		throw new RuntimeException('Incorrect fresh exporter defaults.');
	}
	$values = ['enabled' => true, 'port' => 19123, 'collectors' => ['time', 'boottime'], 'revision' => $first['revision']];
	foreach ([['enabled' => 1], ['port' => 0], ['port' => 65536], ['collectors' => []], ['collectors' => ['time', 'time']],
		['collectors' => ['exec']], ['listen_iface' => 'wan'], ['extra_flags' => '--web.config.file=x']] as $bad) {
		rejected(InvalidArgumentException::class, fn() => $save($bad + $values));
	}
	$saved = $save($values);
	if ($saved !== $page->values() || $saved['collectors'] !== ['boottime', 'time'] || !str_contains($store->read(), '<other>keep</other>')) {
		throw new RuntimeException('Settings were not serialized, or unrelated package settings changed.');
	}
	rejected(DomainException::class, fn() => $save($values));
	// A package that tries to reacquire its router's lock would hang this worker.
	$worker = proc_open([PHP_BINARY, __FILE__, '--transaction-worker', $dir], [], $pipes);
	if (!is_resource($worker)) {
		throw new RuntimeException('Cannot start the transaction worker.');
	}
	$deadline = hrtime(true) + 5_000_000_000;
	do {
		$status = proc_get_status($worker);
		if (!$status['running']) {
			break;
		}
		usleep(20000);
	} while (hrtime(true) < $deadline);
	if ($status['running']) {
		proc_terminate($worker, 9);
	}
	proc_close($worker);
	if ($status['running'] || $status['exitcode'] !== 0) {
		throw new RuntimeException('The package write failed to return under the router configuration lock.');
	}
	$store->update(static fn(string $xml): string => str_replace('<other>keep', '<other>changed', $xml));
	if ($page->values() !== $saved) {
		throw new RuntimeException('An unrelated System change invalidated package settings.');
	}
	if (($argv[1] ?? null) === '--native') {
		if (PHP_OS !== 'FreeBSD' || (new FreeSense\System\Native\SystemInfo())->sysctlOrNull('security.jail.jailed') !== 1) {
			throw new RuntimeException('Native exporter acceptance requires a disposable VNET jail.');
		}
		$service = new ExporterService("$dir/runtime", $argv[2]);
		$native = new Settings($store, $service);
		$apply = fn(string $revision): array => $store->editDocument(
			fn(DOMDocument $doc): array => $native->execute('apply', ['revision' => $revision], $doc)
		);
		try {
			$apply($saved['revision']);
			$page->reconcile($service, $saved['revision']);
			$metrics = file_get_contents('http://127.0.0.1:19123/metrics', context: stream_context_create(['http' => ['timeout' => 3]]));
			if (!$service->running() || !str_contains($metrics, 'node_time_seconds ') || str_contains($metrics, 'node_cpu_seconds_total{')) {
				throw new RuntimeException('The selected live collector set did not match.');
			}
			$collision = stream_socket_server('tcp://127.0.0.1:19124');
			$next = $save(['port' => 19124] + $saved);
			$requestedXml = $store->read();
			$history = $store->recentBackups();
			try {
				$apply($next['revision']);
				throw new LogicException('Port collision was accepted.');
			} catch (RuntimeException $expected) {
				if (!str_contains($expected->getMessage(), 'previous listener was restored')) {
					throw $expected;
				}
			}
			if ($store->read() !== $requestedXml || $store->recentBackups() !== $history) {
				throw new RuntimeException('Failed apply changed the saved settings or recovery history.');
			}
			fclose($collision);
			$old = file_get_contents('http://127.0.0.1:19123/metrics');
			if (!str_contains($old, 'node_time_seconds ')) {
				throw new RuntimeException('Previous exporter listener was not restored.');
			}
			$page->reconcile($service, $next['revision']);
			$disabled = $save(['enabled' => false] + $next);
			$page->reconcile($service, $disabled['revision']);
			if ($service->running()) {
				throw new RuntimeException('Disabled exporter still running.');
			}
			echo "The real FreeBSD exporter served the selected metrics, restored the old port after conflict and stopped.\n";
		} finally {
			$service->stop();
			foreach (glob("$dir/runtime/*") as $file) {
				unlink($file);
			}
			rmdir("$dir/runtime");
		}
	}
	echo "Exporter defaults, form bounds, collector allowlist, revision conflicts and independent settings passed.\n";
} finally {
	foreach (glob("$dir/*") as $file) {
		if (is_file($file)) {
			unlink($file);
		}
	}
	rmdir($dir);
}
