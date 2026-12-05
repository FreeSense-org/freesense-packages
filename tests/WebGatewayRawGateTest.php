<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{PackageRefused, RawGate};
use FreeSense\Packages\WebGateway\{CachePage, Context, Feeds, Gateway, ListenersPage, ProxyProcess, Raw, Renderer, Service, Spec, Store};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/RawGateFixture.php';
$root = dirname(__DIR__) . '/www/FreeSense-pkg-WebGateway/files/usr/local/';
spl_autoload_register(static function (string $name) use ($root): void {
	$ns = 'FreeSense\\Packages\\WebGateway\\';
	if (str_starts_with($name, $ns) && is_file($root . 'FreeSense/lib/Packages/WebGateway/' . substr($name, strlen($ns)) . '.php')) {
		require $root . 'FreeSense/lib/Packages/WebGateway/' . substr($name, strlen($ns)) . '.php';
	}
});

// Registrations: only the cache page saves the raw field; the grant is the strong, listed one.
$manifests = [];
foreach (glob($root . 'share/FreeSense/web-packages/webgateway*.json') as $file) {
	$manifests[basename($file, '.json')] = json_decode((string)file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
}
foreach ($manifests as $id => $manifest) {
	$saves = isset($manifest['operations']['save']['fields']['custom_options']);
	rgCheck($saves === isset($manifest['rawFields']) && ($manifest['pageGrant'] === 'page-services-webgateway'), "$id: rawFields only where a raw field is saved");
}
rgCheck($manifests['webgateway-cache']['rawFields'] === ['custom_options'] && RawGate::grantFor('page-services-webgateway') === Raw::GRANT
	&& isset(PrivilegeCatalog::STRONG[Raw::GRANT]), 'the cache page declares the raw field with the strong grant');
$confirm = $manifests['webgateway-cache']['operations']['confirmAdvanced'];
rgCheck($confirm['path'] === 'confirm-advanced' && $confirm['label'] === 'Confirm advanced content' && ($confirm['confirmation'] ?? '') !== '', 'confirmAdvanced operation');
foreach (['de_DE', 'da_DK'] as $code) {
	$lang = json_decode((string)file_get_contents($root . "share/FreeSense/lang/webgateway/$code.json"), true, flags: JSON_THROW_ON_ERROR)
		+ json_decode(file_get_contents(dirname(__DIR__) . "/../freesense/src/usr/local/share/FreeSense/lang/core/$code.json"), true);
	foreach (['Confirm advanced content', $confirm['confirmation'], Raw::NOTICE, 'Confirming the expert directives needs the Web Gateway advanced privilege.',
		'The expert directives are confirmed and applied.'] as $text) {
		rgCheck(isset($lang[$text]), "$code translates: $text");
	}
}
rgCheck(str_contains((string)file_get_contents(dirname(__DIR__) . '/www/FreeSense-pkg-WebGateway/pkg-plist'), 'WebGateway/Raw.php'), 'Raw.php is in the plist');

$dir = rgScratch();
try {
	mkdir($dir . '/conf', 0700);
	mkdir($dir . '/state', 0700);
	$store = new ConfigurationStore($dir . '/conf');
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if><descr>Office</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<installedpackages><keep>yes</keep></installedpackages></freesense>');
	$trustFile = $dir . '/state/raw-trust.json';
	$gate = Raw::gate($trustFile);
	rgCheck(Raw::gate()->grant === Raw::GRANT, 'the default gate uses the grant');

	// A recording Squid, so the wiring from trust to the written squid.conf is tested too.
	$process = new class implements ProxyProcess {
		public bool $up = false;
		public function running(): bool { return $this->up; }
		public function start(string $socket): void { $this->up = true; }
		public function stop(): void { $this->up = false; }
		public function reload(): void {}
	};
	$run = static fn(array $argv): array => in_array('-v', $argv, true) ? [0, "Squid Cache: Version 7.1\n"] : [0, ''];
	$service = new Service($dir . '/etc', $dir . '/svc', $run, $process, null, new Feeds($dir . '/svc/feeds', static fn() => null), true, 0, $gate);
	$gateway = new Gateway($store, $service, static fn(): bool => false, $gate);
	$cache = new CachePage($gateway);
	$ordinary = rgIdentity(['page-all', 'page-system-restapi-keys', 'page-services-webgateway'], 'ordinary');
	$holder = rgIdentity(['page-system-restapi-keys', Raw::GRANT], 'holder');
	$readOnly = rgIdentity([Raw::GRANT], 'viewer', true);
	$edit = static fn(object $page, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));
	$stored = static fn(): string => Store::read($store->document())['custom_options'];
	$fieldsOf = static fn(array $values): array => array_intersect_key($values, Spec::pageFields('cache'));
	$save = static function (CachePage $page, array $change) use ($edit, $fieldsOf): array {
		$values = $page->values();
		return $edit($page, 'save', ['revision' => $values['revision']] + $fieldsOf($values) + $change);
	};
	$save2 = static function (CachePage $page, array $change) use ($edit): array {
		return $edit($page, 'save', ['revision' => $page->values()['revision']] + $change);
	};
	$render = static function () use ($store, $service): string {
		[$settings, $context] = [Store::read($store->document()), Context::fromDocument($store->document())];
		return $service->prepare($settings, $context)['freesense.conf'];
	};

	// Nothing raw yet: every caller saves ordinary settings, and none reports content.
	foreach ([$cache, $cache->forIdentity($ordinary), $cache->forIdentity($readOnly)] as $page) {
		$advanced = $page->values()['advanced'];
		rgCheck($advanced['held'] === false && $advanced['present'] === false && $advanced['confirmed'] === true && $advanced['fields'] === ['custom_options'], 'advanced block without content');
	}
	rgCheck($cache->forIdentity($holder)->values()['advanced']['held'] === true, 'the holder holds the grant');

	// Without the grant a save keeps the stored value (here: none), whatever is submitted.
	foreach ([$cache, $cache->forIdentity($ordinary), $cache->forIdentity($readOnly)] as $page) {
		$save2($page, ['custom_options' => 'request_body_max_size 5 MB', 'cache_size_mb' => 2048]);
		rgCheck($stored() === '' && Store::read($store->document())['cache_size_mb'] === '2048', 'a save without the grant keeps the raw field and saves the rest');
	}
	foreach ([$cache, $cache->forIdentity($ordinary), $cache->forIdentity($readOnly)] as $page) {
		rgRefuse(static fn() => $edit($page, 'confirmAdvanced', ['revision' => $page->values()['revision']]), PackageRefused::class, 'confirm without the grant');
	}

	// The deny-list still binds a holder.
	$holderPage = $cache->forIdentity($holder);
	foreach (['http_port 9999', "x\ninclude /etc/passwd", "auth_param basic program /bin/sh", 'http_access allow all'] as $forbidden) {
		rgRefuse(static fn() => $save2($holderPage, ['custom_options' => $forbidden]), InvalidField::class, "protected directive: $forbidden");
	}
	rgCheck($stored() === '' && !is_file($trustFile), 'a refused save stores and confirms nothing');

	// A holder stores content: it is confirmed and written.
	$save2($holderPage, ['custom_options' => 'request_body_max_size 5 MB']);
	rgCheck($stored() === 'request_body_max_size 5 MB' && $gate->confirmedBy() === 'holder' && $gate->trusted(Raw::items(Store::read($store->document()))), 'a holder stores and confirms');
	rgCheck(str_contains($render(), "# Validated expert directives\nrequest_body_max_size 5 MB"), 'confirmed content is written to squid.conf');
	$advanced = $holderPage->values()['advanced'];
	rgCheck($advanced['present'] && $advanced['confirmed'] && $advanced['confirmedBy'] === 'holder' && $holderPage->values()['issues'] === [], 'confirmed status');

	// Without the grant the content cannot be changed, and an unrelated save keeps it and its confirmation.
	foreach ([$cache, $cache->forIdentity($ordinary), $cache->forIdentity($readOnly)] as $page) {
		$save2($page, ['custom_options' => 'cache_mem 1 MB', 'memory_cache_mb' => 256]);
		rgCheck($stored() === 'request_body_max_size 5 MB' && $gate->trusted(Raw::items(Store::read($store->document()))), 'raw value and confirmation survive a save without the grant');
		$save2($page, ['custom_options' => '']);
		rgCheck($stored() === 'request_body_max_size 5 MB', 'a save without the grant cannot clear it either');
	}
	rgCheck(str_contains($render(), 'request_body_max_size 5 MB'), 'still written after those saves');

	// Import, restore or replica: content in the document with no trust record is stored, reported, and not written.
	unlink($trustFile);
	rgCheck($cache->forIdentity($holder)->values()['advanced']['confirmed'] === false && $cache->forIdentity($holder)->values()['issues'] === [Raw::NOTICE], 'waiting content is reported');
	$page = $cache->forIdentity($ordinary)->values();
	rgCheck($page['advanced']['present'] && !$page['advanced']['confirmed'] && $page['issues'] === [Raw::NOTICE] && !$page['advanced']['held'], 'reported to an ordinary user too');
	rgCheck(!str_contains($render(), 'request_body_max_size') && !str_contains($render(), 'Validated expert directives'), 'unconfirmed content is not written');
	$settings = Store::read($store->document());
	$context = Context::fromDocument($store->document());
	$config = (new Renderer($settings, $context))->config('/d');
	rgCheck(!str_contains($config, 'request_body_max_size') && (new Renderer($settings, $context))->issues() === [Raw::NOTICE]
		&& str_contains((new Renderer($settings, $context, [], true))->config('/d'), 'request_body_max_size 5 MB') && (new Renderer($settings, $context, [], true))->issues() === [], 'the renderer refuses by default');
	$service->apply($settings, $context);
	rgCheck(!str_contains((string)file_get_contents($service->confFile()), 'request_body_max_size') && is_file($service->confFile()), 'apply writes none either');

	// A save keeps the waiting content waiting, whoever saves.
	foreach ([$cache->forIdentity($ordinary), $holderPage] as $page) {
		$save2($page, ['memory_cache_mb' => 192]);
		rgCheck($stored() === 'request_body_max_size 5 MB' && !$gate->trusted(Raw::items(Store::read($store->document()))) && !is_file($trustFile), 'a save never confirms waiting content');
		rgCheck(!str_contains($render(), 'request_body_max_size'), 'and it stays unwritten');
	}

	// Forged and stale records confirm nothing.
	file_put_contents($trustFile, json_encode(['digest' => RawGate::digest(['settings/custom_options=other']), 'by' => 'holder', 'at' => 1]));
	rgCheck(!$gate->trusted(Raw::items(Store::read($store->document()))), 'a record of other content confirms nothing');
	file_put_contents($trustFile, '{"digest":"x"}');
	rgCheck(!$gate->trusted(Raw::items(Store::read($store->document()))) && !str_contains($render(), 'request_body_max_size'), 'a damaged record confirms nothing');
	unlink($trustFile);

	// Confirming: needs the grant, the current revision, and writes the content at once.
	rgRefuse(static fn() => $edit($holderPage, 'confirmAdvanced', ['revision' => str_repeat('0', 64)]), DomainException::class, 'stale revision');
	rgCheck(!is_file($trustFile), 'a stale confirm records nothing');
	foreach ([$cache, $cache->forIdentity($ordinary), $cache->forIdentity($readOnly)] as $page) {
		rgRefuse(static fn() => $edit($page, 'confirmAdvanced', ['revision' => $page->values()['revision']]), PackageRefused::class, 'confirm without the grant');
	}
	rgCheck(!is_file($trustFile), 'a refused confirm records nothing');
	$edit($holderPage, 'confirmAdvanced', ['revision' => $holderPage->values()['revision']]);
	rgCheck($gate->confirmedBy() === 'holder' && $holderPage->values()['advanced']['confirmed'] && str_contains($render(), 'request_body_max_size 5 MB'), 'a holder confirms the stored content');
	// Content changed after the confirmation (an import over it) is waiting again.
	$changed = Store::read($store->document());
	$changed['custom_options'] = 'request_body_max_size 9 MB';
	$store->editDocument(static function (DOMDocument $doc) use ($changed): void { Store::write($doc, $changed); });
	rgCheck(!$holderPage->values()['advanced']['confirmed'] && !str_contains($render(), 'request_body_max_size'), 'changed content is no longer confirmed');

	// The other pages do not carry a raw field, and the Listeners page keeps working with an identity.
	$listeners = (new ListenersPage($gateway))->forIdentity($ordinary);
	rgCheck(!array_key_exists('advanced', $listeners->values()), 'a page without raw fields reports no advanced block');
} finally {
	rgClean($dir);
}
echo "WebGatewayRawGate ok\n";
