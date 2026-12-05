<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Packages\Frr\{GlobalPage,Raw,Service,Store};

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/RawGateFixture.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-frr/files/usr/local/FreeSense/lib/Packages/Frr/';
spl_autoload_register(static function (string $name) use ($lib): void {
	$ns = 'FreeSense\\Packages\\Frr\\';
	if (str_starts_with($name, $ns) && is_file($lib . substr($name, strlen($ns)) . '.php')) require_once $lib . substr($name, strlen($ns)) . '.php';
});

$dir = rgScratch();
try {
	rgCheck(isset(PrivilegeCatalog::STRONG[Raw::GRANT]) && Raw::GRANT === RawGate::grantFor('page-services-frr') && Raw::gate()->grant === Raw::GRANT, 'FRR uses the shared gate and its derived grant');
	$registration = json_decode(file_get_contents(dirname($lib, 4) . '/share/FreeSense/web-packages/frr.json'), true);
	rgCheck($registration['rawFields'] === ['frr'] && isset($registration['operations']['confirmAdvanced']['confirmation']), 'registration declares the raw field and the confirmation');

	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>192.0.2.10</ipaddr><subnet>24</subnet></wan></interfaces>'
		. '<installedpackages><frr><config><enable>on</enable></config></frr></installedpackages></freesense>');
	$trustFile = $dir . '/trust.json';
	$gate = Raw::gate($trustFile);
	$noop = static fn(array $argv): int => 0;
	$service = new Service($dir . '/etc', $dir . '/rc/frr', $noop, null, keyDirectory: $dir . '/keys', gate: $gate);
	$ordinary = rgIdentity(['page-services-frr']);
	$all = rgIdentity(['page-all']);
	$holder = rgIdentity(['page-services-frr', Raw::GRANT], 'carol');
	$readonly = rgIdentity([Raw::GRANT], 'ro', true);
	$page = static fn(?object $who, string $class = GlobalPage::class) => $who === null ? new $class($store, $service, $gate) : (new $class($store, $service, $gate))->forIdentity($who);
	$run = static fn(object $p, string $operation, array $fields) => $store->editDocument(static fn(DOMDocument $doc) => $p->execute($operation, ['revision' => $p::revision($doc)] + $fields, $doc));
	$stored = static fn(): string => Store::read($store->document(), 'raw')['frr'] ?? '';
	$conf = static fn(): ?string => Service::plan($store->document(), $gate)['conf'];

	// No grant: the stored value is kept whatever is submitted, with any non-holder.
	foreach ([$ordinary, $all, null, $readonly] as $who) {
		$run($page($who), 'saveRaw', ['frr' => "hostname evil\n"]);
		rgCheck($stored() === '', 'a save without the grant stores no raw content');
		rgRefuse(static fn() => $run($page($who), 'confirmAdvanced', []), PackageRefused::class, 'confirmation without the grant');
	}

	// The holder stores content; it is confirmed by the holder and rendered.
	$run($page($holder), 'saveRaw', ['frr' => "hostname held\n"]);
	rgCheck($stored() === "hostname held\n" && $gate->confirmedBy() === 'carol', 'a holder stores and confirms raw content');
	rgCheck($conf() === "hostname held\n", 'confirmed content is rendered');
	// Without the grant a save keeps it, and the masked value of the form changes nothing.
	$run($page($ordinary), 'saveRaw', ['frr' => 'x']);
	$run($page($ordinary), 'saveRaw', ['frr' => Store::MASK]);
	rgCheck($stored() === "hostname held\n" && $conf() === "hostname held\n", 'an ordinary save keeps the confirmed content');
	// Page values report the gate.
	$advanced = $page($ordinary)->values()['advanced'];
	rgCheck($advanced['held'] === false && $advanced['present'] === true && $advanced['confirmed'] === true && $advanced['fields'] === ['frr'], 'values report advanced');
	rgCheck($page($holder)->values()['advanced']['held'] === true && $page(null)->values()['advanced']['held'] === false, 'held is per identity');

	// Import/restore: content without a trust record is stored but not rendered.
	unlink($trustFile);
	rgCheck($stored() === "hostname held\n" && $conf() !== "hostname held\n" && !str_contains((string)$conf(), 'held'), 'unconfirmed raw content is not rendered');
	rgCheck(Service::plan($store->document(), $gate)['skipped'] === true && $page($ordinary)->values()['issues'] !== [], 'the plan and the page report the waiting content');
	rgCheck(Service::rawTrusted($store->document(), $gate) === false, 'not trusted without a record');
	// Applying uses the same check.
	$message = $service->apply($store->document());
	rgCheck($message === Service::WAITING && !str_contains((string)file_get_contents($dir . '/etc/frr.conf'), 'held'), 'apply leaves unconfirmed raw content out');
	// A holder's unrelated save does not confirm waiting content.
	$run($page($holder), 'saveGlobal', ['enable' => true, 'logging' => true]);
	rgCheck(!Service::rawTrusted($store->document(), $gate), 'a holder save of another setting does not confirm');
	$run($page($holder), 'saveGlobal', ['enable' => true]);
	rgCheck(!Service::rawTrusted($store->document(), $gate), 'a holder save of the global form does not confirm');
	// Forged and stale records confirm nothing.
	file_put_contents($trustFile, json_encode(['digest' => str_repeat('0', 64), 'by' => 'carol', 'at' => time()]));
	rgCheck(!Service::rawTrusted($store->document(), $gate), 'a forged record confirms nothing');
	// Explicit confirmation by a holder, then a changed content is stale.
	$run($page($holder), 'confirmAdvanced', []);
	rgCheck(Service::rawTrusted($store->document(), $gate) && $conf() === "hostname held\n", 'a holder confirms the waiting content');
	$run($page($holder), 'saveRaw', ['frr' => "hostname other\n"]);
	copy($trustFile, $trustFile . '.old');
	$run($page($holder), 'saveRaw', ['frr' => "hostname third\n"]);
	copy($trustFile . '.old', $trustFile);
	rgCheck(!Service::rawTrusted($store->document(), $gate), 'a stale record does not confirm changed content');

	// Per-daemon raw text from an import is gated too.
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><installedpackages><frr><config><enable>on</enable></config></frr>'
		. '<frrbgp><config><enable>on</enable></config></frrbgp><frrglobalraw><config><bgpd>' . base64_encode("router bgp 1\n") . '</bgpd></config></frrglobalraw></installedpackages></freesense>');
	unlink($trustFile);
	rgCheck(Raw::items($store->document()) !== [] && !str_contains((string)$conf(), 'router bgp 1'), 'imported daemon text is stored but not rendered');
	$gate->confirm(Raw::items($store->document()), 'carol');
	rgCheck(str_contains((string)$conf(), 'router bgp 1'), 'confirmed daemon text is rendered');
} finally {
	rgClean($dir);
}
echo "FRR raw gate checks passed.\n";
