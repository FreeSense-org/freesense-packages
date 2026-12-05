<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Packages\Suricata\{Config, InterfacesPage, Paths, Raw, Service, Store, Yaml};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/RawGateFixture.php';
$prefix = dirname(__DIR__) . '/security/FreeSense-pkg-suricata/files/usr/local';
spl_autoload_register(static function (string $name) use ($prefix): void {
	$ns = 'FreeSense\\Packages\\Suricata\\';
	if (str_starts_with($name, $ns) && is_file($prefix . '/FreeSense/lib/Packages/Suricata/' . substr($name, strlen($ns)) . '.php')) {
		require $prefix . '/FreeSense/lib/Packages/Suricata/' . substr($name, strlen($ns)) . '.php';
	}
});
putenv('FREESENSE_PACKAGE_PREFIX=' . $prefix);

$directory = rgScratch();
try {
	$paths = new Paths($directory . '/root');
	$gate = new RawGate(Raw::GRANT, $paths->rawTrust());
	rgCheck($gate->grant === 'page-services-suricata-advanced' && Raw::GRANT === RawGate::grantFor('page-services-suricata'), 'the grant');
	$confDir = $directory . '/conf';
	mkdir($confDir, 0700);
	$store = new ConfigurationStore($confDir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><descr>WAN</descr></wan><lan><enable/><if>em1</if><descr>Office</descr></lan></interfaces><installedpackages/></freesense>');
	$suricata = new Store($store, new Service($paths, null, null, null, $gate));
	$run = static fn(object $page, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $d): array => $page->execute($operation, $fields, $d));
	$plain = new InterfacesPage($suricata, $gate);
	$ordinary = $plain->forIdentity(rgIdentity(['page-services-suricata']));
	$pageAll = $plain->forIdentity(rgIdentity(['page-all']));
	$none = $plain->forIdentity(rgIdentity([]));
	$readonly = $plain->forIdentity(rgIdentity([Raw::GRANT], 'ro', true));
	$holder = $plain->forIdentity(rgIdentity([Raw::GRANT], 'carol'));
	$rev = static fn(InterfacesPage $page): string => $page->values()['revision'];
	$uuid = $run($plain, 'create', ['revision' => $rev($plain), 'interface' => 'wan'])['uuid'];
	$other = $run($plain, 'create', ['revision' => $rev($plain), 'interface' => 'lan'])['uuid'];
	$text = static fn(string $id): string => $suricata->current()->interface($id)['configpassthru'];
	$save = static fn(InterfacesPage $page, string $id, string $value) => $run($page, 'saveSettings', ['revision' => $page->values()['revision'], 'uuid' => $id, 'configpassthru' => $value]);
	$yaml = static fn(string $id): string => Yaml::render($suricata->current()->interface($id), $suricata->current()->data['config'], ['dir' => '/x', 'logDir' => '/x/log', 'device' => 'em0', 'home' => [], 'external' => null,
		'rulesFile' => '/x/r', 'configDir' => '/x', 'passthru' => $suricata->service->passthruConfirmed($suricata->current())]);

	// Without the grant a save never adds or changes the text, whatever the caller holds.
	foreach (['ordinary' => $ordinary, 'page-all' => $pageAll, 'no identity' => $plain, 'none' => $none, 'read-only holder' => $readonly] as $label => $page) {
		if ($label === 'read-only holder') {
			// A read-only identity does not hold the strong grant either.
			rgCheck(!$gate->held(rgIdentity([Raw::GRANT], 'ro', true)), 'a read-only holder is not a holder');
		}
		$save($page, $uuid, "include: /tmp/evil.yaml\n");
		rgCheck($text($uuid) === '', "$label cannot add text");
	}
	rgCheck($plain->values()['advanced']['held'] === false && $holder->values()['advanced']['held'] === true && $pageAll->values()['advanced']['held'] === false, 'held is reported');

	// A holder stores; the saved text is confirmed by the same save, so it is rendered at once.
	$save($holder, $uuid, "unix-command: {}\n");
	rgCheck($text($uuid) === "unix-command: {}\n" && $gate->trusted(Raw::items($suricata->current()->interfaces())), 'a holder stores and confirms');
	rgCheck(str_contains($yaml($uuid), 'unix-command: {}'), 'confirmed text is rendered');
	$status = $holder->values()['advanced'];
	rgCheck($status['present'] && $status['confirmed'] && $status['confirmedBy'] === 'carol' && $status['fields'] === ['configpassthru'] && $holder->values()['issues'] === [], 'status');

	// Without the grant a save keeps the stored text of that interface, and the other interface stays empty.
	$save($ordinary, $uuid, "include: /tmp/evil.yaml\n");
	$run($ordinary, 'saveSettings', ['revision' => $rev($ordinary), 'uuid' => $uuid, 'descr' => 'Edge', 'configpassthru' => '']);
	rgCheck($text($uuid) === "unix-command: {}\n" && $suricata->current()->interface($uuid)['descr'] === 'Edge' && $text($other) === '', 'a save without the grant keeps the stored text');
	rgCheck($gate->trusted(Raw::items($suricata->current()->interfaces())), 'the confirmation survives an unrelated save');
	$save($ordinary, $other, "lua: x\n");
	rgCheck($text($other) === '', 'no text for another interface');

	// Confirmation needs the grant.
	foreach ([$ordinary, $pageAll, $none, $plain, $readonly] as $page) {
		rgRefuse(static fn() => $run($page, 'confirmAdvanced', ['revision' => $page->values()['revision']]), PackageRefused::class, 'confirm without the grant');
	}

	// Content that arrives by import or restore stays stored but is neither rendered nor confirmed.
	$store->editDocument(static function (DOMDocument $doc) use ($suricata, $uuid): void {
		$c = $suricata->config($doc);
		$rows = $c->interfaces();
		foreach ($rows as $i => $r) if ($r['uuid'] === $uuid) $rows[$i]['configpassthru'] = "include: /tmp/imported.yaml\n";
		$c->with(['rule' => $rows], ['wan', 'lan'])->write($doc);
	});
	rgCheck($text($uuid) === "include: /tmp/imported.yaml\n" && !$gate->trusted(Raw::items($suricata->current()->interfaces())), 'imported text waits');
	rgCheck(!str_contains($yaml($uuid), '/tmp/imported.yaml') && !str_contains($yaml($uuid), 'Advanced pass-through'), 'imported text is not rendered');
	$waiting = $holder->values();
	rgCheck($waiting['advanced']['present'] && !$waiting['advanced']['confirmed'] && count($waiting['issues']) === 1, 'waiting content is reported');
	rgCheck(!str_contains($yaml($uuid), 'Advanced pass-through'), 'the renderer leaves the text out by default');

	// A holder's unrelated save does not confirm waiting content, an ordinary save neither.
	$run($holder, 'saveSettings', ['revision' => $rev($holder), 'uuid' => $other, 'descr' => 'Other']);
	rgCheck(!$gate->trusted(Raw::items($suricata->current()->interfaces())), 'a holder save does not confirm waiting content');
	$run($ordinary, 'toggle', ['revision' => $rev($ordinary), 'uuid' => $other]);
	rgCheck(!$gate->trusted(Raw::items($suricata->current()->interfaces())), 'an ordinary command does not confirm');

	// A forged or stale record does not trust anything.
	is_dir(dirname($paths->rawTrust())) || mkdir(dirname($paths->rawTrust()), 0700, true);
	file_put_contents($paths->rawTrust(), json_encode(['digest' => RawGate::digest(['forged']), 'by' => 'mallory', 'at' => 1]));
	rgCheck(!$gate->trusted(Raw::items($suricata->current()->interfaces())), 'a forged record');
	file_put_contents($paths->rawTrust(), 'not json');
	rgCheck(!$gate->trusted(Raw::items($suricata->current()->interfaces())), 'a broken record');

	// The holder confirms the waiting content, then it is rendered; a stale revision is refused.
	rgRefuse(static fn() => $run($holder, 'confirmAdvanced', ['revision' => 'stale']), DomainException::class, 'a stale confirmation');
	$run($holder, 'confirmAdvanced', ['revision' => $rev($holder)]);
	rgCheck($gate->trusted(Raw::items($suricata->current()->interfaces())) && $gate->confirmedBy() === 'carol' && str_contains($yaml($uuid), '/tmp/imported.yaml'), 'a holder confirms');

	// Deleting an interface only removes content: the confirmation stays valid for what is left.
	$run($holder, 'delete', ['revision' => $rev($holder), 'uuid' => $uuid]);
	rgCheck($gate->trusted(Raw::items($suricata->current()->interfaces())) && Raw::items($suricata->current()->interfaces()) === [], 'deleting removes the items');

	// The path settings refuse bad values and accept their defaults and good values.
	$bad = ['file_store_logdir' => ['/etc/suricata', '/var/log/suricata/../../etc', '/var/log/suricata/', '/var/log/suricata/a//b', 'relative', '/var/log/suricata-evil/x'],
		'http_log_socket' => ['/tmp/x', '../x', 'a/b', '..', 'a..b', '.hidden'], 'eve_output_socket' => ['/run/x.sock', '../x'], 'suricata_telegraf_unix_socket_name' => ['/x', 'a/../b']];
	foreach ($bad as $field => $values) {
		foreach ($values as $value) {
			rgRefuse(static fn() => $run($holder, $field === 'eve_output_socket' ? 'saveEve' : 'saveSettings', ['revision' => $rev($holder), 'uuid' => $other, $field => $value]),
				InvalidField::class, "$field $value");
		}
	}
	$run($holder, 'saveSettings', ['revision' => $rev($holder), 'uuid' => $other, 'file_store_logdir' => '/var/log/suricata/files/a-b', 'http_log_socket' => 'http.sock', 'suricata_telegraf_unix_socket_name' => 'telegraf.sock']);
	$run($holder, 'saveEve', ['revision' => $rev($holder), 'uuid' => $other, 'eve_output_socket' => 'eve.sock']);
	$run($holder, 'saveSettings', ['revision' => $rev($holder), 'uuid' => $other, 'file_store_logdir' => '', 'http_log_socket' => '']);
	rgCheck($suricata->current()->interface($other)['eve_output_socket'] === 'eve.sock' && $suricata->current()->interface($other)['file_store_logdir'] === '', 'good path values');
	$manifest = json_decode((string)file_get_contents($prefix . '/share/FreeSense/web-packages/suricata-interfaces.json'), true, 512, JSON_THROW_ON_ERROR);
	rgCheck($manifest['rawFields'] === ['configpassthru'] && $manifest['operations']['confirmAdvanced']['path'] === 'confirm-advanced' && $manifest['operations']['confirmAdvanced']['label'] === 'Confirm advanced content', 'the registration');
	echo "SuricataRawGateTest ok\n";
} finally {
	rgClean($directory);
}
