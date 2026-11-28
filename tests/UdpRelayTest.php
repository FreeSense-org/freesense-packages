<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Packages\UdpRelay\RelayService;
use FreeSense\Packages\UdpRelay\Settings;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__, 2) . '/freesense/tests/FakeSystemFacts.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-udpbroadcastrelay/files/usr/local/FreeSense/lib/Packages/UdpRelay/';
foreach (['RelayCatalog', 'RelaySlot', 'RelayService', 'Settings'] as $class) {
	require_once $lib . $class . '.php';
}
function checkRelay(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
function rejectRelay(Closure $op, string $class, ?string $field = null): void {
	try {
		$op();
	} catch (Throwable $error) {
		checkRelay($error instanceof $class && ($field === null || ($error instanceof InvalidField && $error->field === $field)),
			'Unexpected rejection from the relay implementation.');
		return;
	}
	throw new RuntimeException('Expected relay rejection.');
}

$dir = sys_get_temp_dir() . '/fs-udp-relays-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
mkdir("$dir/config", 0700);
$store = new ConfigurationStore("$dir/config");
$store->initialize();
$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if></lan>'
	. '<opt1><enable/><if>em2</if></opt1><opt2><enable/><if>em3</if></opt2><opt3><enable/><if>em4</if></opt3></interfaces>'
	. '<installedpackages><keep>other settings</keep></installedpackages></freesense>');
$settings = new Settings($store);
$run = static fn(string $op,array $fields): array => $store->editDocument(
	static fn(DOMDocument $doc): array => $settings->execute($op, $fields, $doc));
$save = static fn(string $op,array $fields): array => $run($op, ['revision' => $settings->values()['revision']] + $fields);
$row = ['id' => 0, 'enabled' => true, 'roles' => ['lan', 'opt1'], 'port' => 40000, 'description' => 'Discovery A'];
$os = (object)['rows' => [], 'next' => 100, 'broken' => [], 'starts' => 0, 'stops' => 0, 'reads' => 0];
$process = static fn(PrivateServiceState $slot, array $args): object => new class($os, basename($slot->directory), $args) {
	public function __construct(private object $os, private string $id, private array $args) {}
	public function pid(): ?int {
		$row = $this->os->rows[$this->id] ?? null;
		if ($row !== null && $row['args'] !== $this->args) {
			throw new RuntimeException('Foreign worker owns the PID record.');
		}
		return $row['pid'] ?? null;
	}
	public function start(Closure $ready): void {
		checkRelay($this->pid() === null, 'Started an existing instance');
		++$this->os->starts;
		$pid = ++$this->os->next;
		$this->os->rows[$this->id] = ['pid' => $pid, 'args' => $this->args];
		if (!$ready($pid)) {
			throw new RuntimeException('Synthetic occupied port');
		}
	}
	public function stop(): void {
		if ($this->pid() !== null) {
			++$this->os->stops;
			unset($this->os->rows[$this->id]);
		}
	}
};
$kernel = new FakeSystemFacts();
$kernel->interfaceResolver = static function () use ($os): array {
	++$os->reads;
	$rows = [];
	foreach (range(1, 4) as $i) {
		$rows[] = ['name' => "em$i", 'mtu' => 1500, 'flags' => ['UP', 'BROADCAST', 'RUNNING', 'SIMPLEX', 'MULTICAST'],
			'addresses' => [['family' => 'inet', 'address' => "192.0.$i.1", 'prefix' => 24]]];
	}
	return $rows;
};
$observed = new SnapshotCollector($kernel);
$state = new PrivateServiceState("$dir/relay");
$service = new RelayService($state, $observed, $process,
	static fn(int $pid, int $port): bool => !in_array($port, $os->broken, true));
try {
	$start = $settings->values();
	checkRelay(!$start['enabled'] && $start['instances'] === [] && $start['availableRoles'] === ['lan','opt1','opt2','opt3'], 'Fresh package or internal choices');
	foreach ([['port'=>0], ['port'=>65536], ['roles'=>['lan','wan']], ['roles'=>['lan']], ['roles'=>['lan','lan']],
		['description'=>str_repeat('a',161)], ['id'=>64]] as $invalid) {
		rejectRelay(fn() => $save('instance', $invalid + $row), InvalidField::class, array_key_first($invalid));
	}
	checkRelay($start === $settings->values(), 'Failed edit changed desired state');
	$save('instance', $row);
	rejectRelay(fn() => $run('settings',['revision'=>$start['revision'],'enabled'=>true]), DomainException::class);
	rejectRelay(fn() => $save('instance', ['roles'=>['opt1','opt2']] + $row), InvalidField::class, 'port');
	$second = ['roles'=>['opt2','opt3'], 'description'=>'Discovery B'] + $row;
	$save('instance', $second);
	$settings->reconcile($service);
	checkRelay($service->active() === [] && $os->starts === 0, 'Disabled service launched an instance');
	$save('settings', ['enabled'=>true]);
	$settings->reconcile($service);
	$firstRun = $service->active();
	checkRelay(array_column($firstRun,'id') === [1,2] && $os->starts === 2 && $os->reads === 1 && $os->rows['instance-1']['args'] ===
		['--id','1','--port','40000','--dev','em1','--dev','em2'], 'Desired roles, native contract or shared collection');
	$save('instance', ['id'=>1,'description'=>'Changed display label'] + $row);
	$settings->reconcile($service);
	checkRelay($service->active() === $firstRun && $os->starts === 2 && $os->stops === 0, 'Description-only save interrupted running relays');
	$save('instance', ['id'=>1,'port'=>40001] + $row);
	$settings->reconcile($service);
	checkRelay($os->starts === 3 && $os->stops === 1 && $service->active()[1] === $firstRun[1], 'Unrelated instance restarted');
	$os->broken = [40002];
	$save('instance', ['id'=>1,'port'=>40002] + $row);
	rejectRelay(fn() => $settings->reconcile($service), RuntimeException::class);
	checkRelay($service->active() === [$firstRun[1]], 'Failed replacement disrupted the healthy relay or kept a withdrawn port');
	$save('instance', ['id'=>1,'port'=>40001] + $row);
	$settings->reconcile($service);
	$store->update(static fn(string $xml): string => str_replace('<if>em2</if>', '<if>em5</if>', $xml));
	rejectRelay(fn() => $settings->reconcile($service), RuntimeException::class);
	checkRelay($service->active() === [$firstRun[1]], 'Role reassignment silently moved a relay to another network');
	$save('remove', ['id'=>1]);
	$settings->reconcile($service);
	checkRelay(array_column($settings->values()['instances'],'id') === [2] && $service->active() === [$firstRun[1]], 'Removal reassigned the remaining native ID');
	$service->stop();
	checkRelay($service->active() === [] && str_contains($store->read(), '<keep>other settings</keep>'), 'Stop damaged persistent configuration');
	(new Settings($store))->reconcile($service);
	checkRelay(array_column($service->active(),'id') === [2], 'Restart did not replay the surviving desired instance');
	$os->rows['instance-2']['args'] = ['foreign'];
	rejectRelay($service->stop(...), RuntimeException::class);
	checkRelay($os->rows['instance-2']['args'] === ['foreign'], 'Removal stopped a foreign worker');
	echo "UDP relay catalog, scoped operations, independent restart, role drift, failed startup and durable desired state passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
