<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{PackageRefused,RawGate};
use FreeSense\Packages\Telegraf\{Raw,Settings,TelegrafConfiguration,TelegrafCredentials,TelegrafPolicy};

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/RawGateFixture.php';
$lib = dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-Telegraf/files/usr/local/FreeSense/lib/Packages/Telegraf';
foreach (['Raw', 'TelegrafPolicy', 'TelegrafCredentials', 'TelegrafConfiguration', 'Settings'] as $class) {
	require "$lib/$class.php";
}

$dir = rgScratch();
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>edge</hostname><domain>example.test</domain></system></freesense>');
	$gate = Raw::gate($dir . '/trust/raw-trust.json');
	$vault = new TelegrafCredentials($store);
	$render = new TelegrafConfiguration($vault, $gate);
	$page = new Settings($store, $gate);
	$holder = rgIdentity(['page-services-telegraf', 'page-services-telegraf-advanced']);
	$ordinary = rgIdentity(['page-services-telegraf']);
	$all = rgIdentity(['page-all']);
	$readonly = rgIdentity(['page-services-telegraf', 'page-services-telegraf-advanced'], 'ro', true);
	$base = ['enabled' => false, 'interval' => 10, 'shortHostname' => false, 'netstat' => false, 'output' => 'graphite', 'host' => 'collector.example', 'port' => 2003];
	$raw = "[[inputs.exec]]\ncommands = [\"/bin/true\"]\n";
	$revision = static fn(): string => Settings::snapshot($store->document())['revision'];
	$saved = static fn(): string => TelegrafPolicy::fromDocument($store->document())->record()['rawConfig'];
	$as = static fn(?FreeSense\Auth\ApiIdentity $who): Settings => $who === null ? $page : $page->forIdentity($who);
	$run = static fn(?FreeSense\Auth\ApiIdentity $who, string $operation, array $fields) => $store->editDocument(
		fn(DOMDocument $doc): array => $as($who)->execute($operation, $fields + ['revision' => TelegrafPolicy::fromDocument($doc)->snapshot($doc)['revision']], $doc));
	$text = static fn(): string => $render->render(TelegrafPolicy::fromDocument($store->document()));
	$status = static fn(?FreeSense\Auth\ApiIdentity $who): array => $as($who)->values();

	// The registration declares the gated field and the confirm operation.
	$registration = FreeSense\Http\Packages\PackageRegistration::installed(dirname($lib, 4))['telegraf'];
	rgCheck($registration->rawFields === ['rawConfig'], 'rawFields not registered');

	// Without the grant (ordinary, page-all, no identity) a save never sets raw content.
	foreach ([['ordinary', $ordinary], ['page-all', $all], ['no identity', null]] as [$name, $who]) {
		rgCheck(!$gate->held($who), "$name holds the grant");
		rgRefuse(fn() => $run($who, 'confirmAdvanced', []), PackageRefused::class, "$name confirmed");
		$run($who, 'save', $base + ['rawConfig' => $raw]);
		rgCheck($saved() === '', "$name stored raw content");
	}
	rgRefuse(fn() => $run($readonly, 'confirmAdvanced', []), PackageRefused::class, 'read-only holder confirmed');

	// A holder stores content; it is confirmed by that save and rendered.
	$run($holder, 'save', $base + ['rawConfig' => $raw]);
	rgCheck($saved() === $raw && str_contains($text(), '[[inputs.exec]]') && $gate->trusted(Raw::items(['rawConfig' => $raw])), 'holder content not stored and confirmed');
	rgCheck($status($holder)['advanced']['confirmed'] === true && $status($holder)['issues'] === [], 'status of confirmed content');

	// An ordinary save keeps the stored value and the confirmation, even when the API sends other content.
	$run($ordinary, 'save', ['interval' => 20, 'rawConfig' => "[[inputs.exec]]\ncommands = [\"/bin/evil\"]\n"] + $base);
	rgCheck($saved() === $raw && str_contains($text(), '/bin/true') && !str_contains($text(), 'evil'), 'ordinary save changed raw content');
	$run($ordinary, 'save', ['interval' => 30] + $base);
	rgCheck($saved() === $raw && str_contains($text(), '[[inputs.exec]]'), 'a save without the field dropped the stored value');

	// Import, restore or replica: content in the configuration without a trust record is stored but not rendered, and reported.
	$settings = TelegrafPolicy::fromDocument($store->document())->record();
	unlink($dir . '/trust/raw-trust.json');
	rgCheck(!str_contains($text(), 'inputs.exec') && !str_contains($text(), 'Additional Raw Options') && $saved() === $raw, 'unconfirmed content was rendered or lost');
	$values = $status($holder);
	rgCheck($values['advanced']['present'] && !$values['advanced']['confirmed'] && count($values['issues']) === 1 && $values['rawConfig'] === $raw, 'unconfirmed content not reported');
	rgCheck($status($ordinary)['advanced']['held'] === false, 'ordinary caller reported as holder');

	// A holder's unrelated save does not confirm the waiting content; an ordinary caller cannot confirm.
	$run($holder, 'save', ['interval' => 40] + $base + ['rawConfig' => $raw]);
	rgCheck(!$gate->trusted(Raw::items(['rawConfig' => $raw])) && !str_contains($text(), 'inputs.exec'), 'a holder save confirmed waiting content');
	$run($ordinary, 'save', ['interval' => 41] + $base);
	rgCheck(!str_contains($text(), 'inputs.exec'), 'an ordinary save confirmed waiting content');
	rgRefuse(fn() => $run($ordinary, 'confirmAdvanced', []), PackageRefused::class, 'ordinary confirm');

	// A forged or stale record confirms nothing.
	$gate->confirm(['rawConfig=something else'], 'mallory');
	rgCheck(!str_contains($text(), 'inputs.exec'), 'a stale record confirmed other content');
	file_put_contents($dir . '/trust/raw-trust.json', '{"digest":"x"}');
	rgCheck(!str_contains($text(), 'inputs.exec'), 'a forged record confirmed content');

	// A holder confirms what is saved; changing it afterwards by a save of an ordinary user keeps the confirmation only for the same content.
	$confirmed = $run($holder, 'confirmAdvanced', []);
	rgCheck($confirmed['confirmed'] === true && $gate->confirmedBy() === 'alice' && str_contains($text(), '[[inputs.exec]]'), 'holder confirmation did not render');
	$run($holder, 'save', $base + ['rawConfig' => "[[inputs.cpu]]\n"]);
	rgCheck(str_contains($text(), 'inputs.cpu'), 'holder change was not confirmed');
	$run($holder, 'save', $base);
	rgCheck($saved() === '' && $gate->trusted([]), 'a holder save without the field did not clear it');
	echo "TelegrafRawGateTest ok\n";
} finally {
	rgClean($dir);
}
