<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{PackageRefused,RawGate};
use FreeSense\Packages\SyslogNg\{Raw,Settings,SyslogConfiguration,SyslogPolicy};

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/RawGateFixture.php';
$lib = dirname(__DIR__) . '/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg/';
spl_autoload_register(static function (string $name) use ($lib): void {
	$ns = 'FreeSense\\Packages\\SyslogNg\\';
	if (str_starts_with($name, $ns) && is_file($lib . substr($name, strlen($ns)) . '.php')) require_once $lib . substr($name, strlen($ns)) . '.php';
});

$dir = rgScratch();
try {
	rgCheck(isset(PrivilegeCatalog::STRONG[Raw::GRANT]) && Raw::GRANT === RawGate::grantFor('page-services-syslogng') && Raw::gate()->grant === Raw::GRANT, 'shared gate and derived grant');
	$registration = json_decode(file_get_contents(dirname($lib, 4) . '/share/FreeSense/web-packages/syslog-ng.json'), true);
	rgCheck($registration['rawFields'] === ['objects'] && isset($registration['operations']['confirmAdvanced']['confirmation'])
		&& $registration['operations']['confirmAdvanced']['path'] === 'confirm-advanced', 'registration declares the raw field and the confirmation');
	foreach (['de_DE', 'da_DK'] as $code) {
		$catalogue = json_decode(file_get_contents(dirname($lib, 4) . "/share/FreeSense/lang/syslog-ng/$code.json"), true) + json_decode(file_get_contents(dirname(__DIR__) . "/../freesense/src/usr/local/share/FreeSense/lang/core/$code.json"), true);
		foreach (['Confirm advanced content', $registration['operations']['confirmAdvanced']['confirmation']] as $text) rgCheck(isset($catalogue[$text]), "$code lacks $text");
	}

	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$trust = $dir . '/trust.json';
	$gate = Raw::gate($trust);
	$ordinary = rgIdentity(['page-services-syslogng']);
	$all = rgIdentity(['page-all']);
	$holder = rgIdentity(['page-services-syslogng', Raw::GRANT], 'carol');
	$readonly = rgIdentity([Raw::GRANT], 'ro', true);
	$page = static fn(?object $who) => $who === null ? new Settings($store, $gate) : (new Settings($store, $gate))->forIdentity($who);
	$run = static fn(Settings $p, string $operation, array $fields) => $store->editDocument(static fn(DOMDocument $doc) => $p->execute($operation,
		['revision' => Settings::snapshot($doc)['revision']] + $fields, $doc));
	$base = array_diff_key(SyslogPolicy::fromDocument($store->document())->settings, ['objects' => 1, 'dca' => 1, 'certificate' => 1]);
	$evil = [['type' => 'destination', 'name' => 'd_x', 'parameters' => '{ program("/bin/sh -c id"); };'],
		['type' => 'log', 'name' => 'l_x', 'parameters' => '{ source(_DEFAULT); destination(d_x); };']];
	$stored = static fn(): array => SyslogPolicy::fromDocument($store->document())->settings['objects'];
	$policy = static fn(): SyslogPolicy => SyslogPolicy::fromDocument($store->document());

	// No grant: a save keeps the stored (here: no) objects, confirmation is refused.
	foreach ([$ordinary, $all, null, $readonly] as $who) {
		$run($page($who), 'save', ['objects' => $evil] + $base);
		rgCheck($stored() === [], 'a save without the grant stores no objects');
		rgRefuse(static fn() => $run($page($who), 'confirmAdvanced', []), PackageRefused::class, 'confirmation without the grant');
	}
	// The holder stores objects: confirmed, rendered, and an ordinary save keeps them.
	$run($page($holder), 'save', ['objects' => $evil] + $base);
	rgCheck(count($stored()) === 2 && $gate->confirmedBy() === 'carol', 'a holder stores and confirms');
	$withObjects = $policy()->withObjectsConfirmed(true);
	rgCheck(str_contains(SyslogConfiguration::render($withObjects), 'program("/bin/sh -c id")'), 'confirmed objects render');
	$run($page($ordinary), 'save', ['objects' => [['type' => 'filter', 'name' => 'f_y', 'parameters' => '{ level(err); };']]] + $base);
	$run($page($all), 'save', ['objects' => []] + $base);
	rgCheck($stored() === $withObjects->settings['objects'] && $gate->trusted(Raw::items($stored())), 'ordinary saves keep the stored objects and the confirmation');
	$advanced = $page($ordinary)->values()['advanced'];
	rgCheck($advanced['held'] === false && $advanced['present'] && $advanced['confirmed'] && $advanced['fields'] === ['objects'], 'values report advanced');
	rgCheck($page($holder)->values()['advanced']['held'] === true && $page(null)->values()['advanced']['held'] === false, 'held is per identity');

	// Renderer refusal by default; a withheld set leaves no dangling reference and the default options come back.
	$plain = SyslogConfiguration::render($policy());
	rgCheck(!str_contains($plain, 'program(') && !str_contains($plain, 'd_x') && !str_contains($plain, 'l_x') && str_contains($plain, 'options { flush-lines(1)'), 'default render withholds every object');
	rgCheck(SyslogConfiguration::issues($policy()) !== [] && SyslogConfiguration::issues($withObjects) === [], 'the withheld objects are reported');

	// Import/restore: stored, not rendered, reported.
	unlink($trust);
	rgCheck(count($stored()) === 2 && $page($ordinary)->values()['issues'] !== [] && $page($ordinary)->values()['advanced']['confirmed'] === false, 'imported objects are stored and reported');
	rgCheck(!$gate->trusted(Raw::items($stored())), 'not trusted without a record');
	// A holder's unrelated save does not confirm waiting content.
	$run($page($holder), 'save', ['objects' => $stored(), 'port' => 5141] + $base);
	rgCheck(!$gate->trusted(Raw::items($stored())), 'a holder save of another setting does not confirm');
	// Forged record.
	file_put_contents($trust, json_encode(['digest' => str_repeat('0', 64), 'by' => 'carol', 'at' => time()]));
	rgCheck(!$gate->trusted(Raw::items($stored())), 'a forged record confirms nothing');
	// Confirmation by the holder; stale after a change.
	$run($page($holder), 'confirmAdvanced', []);
	rgCheck($gate->trusted(Raw::items($stored())), 'a holder confirms the waiting content');
	copy($trust, $trust . '.old');
	$run($page($holder), 'save', ['objects' => [$evil[0]]] + $base);
	copy($trust . '.old', $trust);
	rgCheck(!$gate->trusted(Raw::items($stored())), 'a stale record does not confirm changed content');
	// Removing content only keeps an earlier confirmation for a non-holder.
	$run($page($holder), 'confirmAdvanced', []);
	$run($page($holder), 'save', ['objects' => [$evil[0], $evil[1]]] + $base);
	rgCheck($gate->trusted(Raw::items($stored())), 'a holder save confirms its own content');
	// Apply path: the policy handed to the runtime renders the objects only while confirmed; the approval stays the stored policy.
	$seen = [];
	$service = new \FreeSense\Packages\SyslogNg\SyslogService($store, static fn(): array => [], static fn(?SyslogPolicy $p): ?array => null,
		static function (?SyslogPolicy $p) use (&$seen): void { $seen[] = $p === null ? '' : SyslogConfiguration::render($p); }, gate: $gate);
	$applyNow = static fn() => $store->editDocument(static fn(DOMDocument $doc) => $service->apply($doc, Settings::snapshot($doc)['revision']));
	$run($page($holder), 'save', ['objects' => $evil] + $base);
	$applyNow();
	rgCheck(str_contains(end($seen), 'program(') && str_contains((string)json_encode($service->approvedPolicy()->record()), 'd_x'), 'confirmed objects reach the runtime');
	unlink($trust);
	$applyNow();
	rgCheck(!str_contains(end($seen), 'program(') && !str_contains(end($seen), 'd_x') && count($service->approvedPolicy()->settings['objects']) === 2
		&& !$service->approvedPolicy()->objectsConfirmed, 'unconfirmed objects are stored and approved but never reach the runtime');
} finally {
	rgClean($dir);
}
echo "Syslog-ng raw gate checks passed.\n";
