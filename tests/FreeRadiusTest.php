<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\FreeRadius\ClientsPage;
use FreeSense\Packages\FreeRadius\ConfigPage;
use FreeSense\Packages\FreeRadius\FieldCatalog;
use FreeSense\Packages\FreeRadius\InterfacesPage;
use FreeSense\Packages\FreeRadius\RadiusRenderer;
use FreeSense\Packages\FreeRadius\RadiusRuntime;
use FreeSense\Packages\FreeRadius\RadiusSections;
use FreeSense\Packages\FreeRadius\Rules;
use FreeSense\Packages\FreeRadius\SettingsPage;
use FreeSense\Packages\FreeRadius\UsersPage;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$port = dirname(__DIR__) . '/net/FreeSense-pkg-freeradius3/files/usr/local';
foreach (glob("$port/FreeSense/lib/Packages/FreeRadius/*.php") as $file) {
	if (!str_ends_with($file, 'Page.php') || str_ends_with($file, 'SectionPage.php')) {
		require_once $file;
	}
}
require_once "$port/FreeSense/lib/Packages/FreeRadius/SectionPage.php";
foreach (glob("$port/FreeSense/lib/Packages/FreeRadius/*Page.php") as $file) {
	require_once $file;
}

function checkRad(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusesRad(Closure $run, ?string $field = null): void {
	try {
		$run();
	} catch (Throwable $caught) {
		if ($field === null || ($caught instanceof InvalidField && $caught->field === $field)) {
			return;
		}
		throw $caught;
	}
	throw new RuntimeException('An invalid FreeRADIUS request was accepted.');
}

// Every field the rules and the renderer name exists in the catalogue of the 1.2 pages.
foreach (['users' => 23, 'macs' => 21, 'clients' => 11, 'interfaces' => 5, 'settings' => 25, 'eap' => 29, 'sql' => 57, 'ldap' => 33, 'ldap2' => 34] as $page => $count) {
	checkRad(count(FieldCatalog::SECTIONS[$page]['fields']) === $count, "Field count of $page.");
}

// Rule helpers.
foreach (['', 'a=b', 'Reply-Message := "hi"', 'Reply-Message := "a", Session-Timeout := 5|Framed-MTU = 1400'] as $ok) {
	Rules::attributes('f', $ok);
}
foreach (['Exec-Program-Wait = "/bin/sh"', 'exec-program := x', 'Auth-Type := Accept', 'nonsense', 'A = "x" ; rm', "A = 1\nB = 2"] as $bad) {
	refusesRad(fn() => Rules::attributes('f', $bad), 'f');
}
checkRad(Rules::ip6OrPrefix('2001:db8::/64') && Rules::ip6OrPrefix('::1') && !Rules::ip6OrPrefix('2001:db8::/129') && !Rules::ip6OrPrefix('x'), 'IPv6 forms.');
checkRad(Rules::url('https://portal.example/login?x=1') && !Rules::url('javascript:alert(1)') && !Rules::url("https://a.example/'"), 'URL form.');

$dir = sys_get_temp_dir() . '/freesense-radius-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	// A 1.2 fixture: two users (one with a one-time password), a client, a listener, settings, SQL and an unrelated element.
	$store->save('<freesense format="2.0"><installedpackages><other>keep</other>'
		. '<freeradius><config><varusersusername>alice</varusersusername><varuserspassword>s3cret</varuserspassword><varuserspasswordencryption>Cleartext-Password</varuserspasswordencryption>'
		. '<varuserssimultaneousconnect>2</varuserssimultaneousconnect><varusersamountoftime>10</varusersamountoftime><varuserspointoftime>Daily</varuserspointoftime>'
		. '<varusersmaxbandwidthdown>5</varusersmaxbandwidthdown><varusersvlanid>20</varusersvlanid><varusersmotpenable>on</varusersmotpenable><varusersextra>keepme</varusersextra></config>'
		. '<config><varusersusername>bob</varusersusername><varuserspassword>pw</varuserspassword><varuserspasswordencryption>Cleartext-Password</varuserspasswordencryption>'
		. '<varusersreplyitemsadditionaloptions>Reply-Message := "Hello"|Session-Timeout := 60</varusersreplyitemsadditionaloptions></config></freeradius>'
		. '<freeradiusclients><config><varclientip>192.168.1.0/24</varclientip><varclientipversion>ipaddr</varclientipversion><varclientsharedsecret>nassecret</varclientsharedsecret>'
		. '<varclientshortname>office</varclientshortname><varclientproto>udp</varclientproto></config></freeradiusclients>'
		. '<freeradiusinterfaces><config><varinterfaceip>*</varinterfaceip><varinterfaceipversion>ipaddr</varinterfaceipversion><varinterfaceport>1812</varinterfaceport>'
		. '<varinterfacetype>auth</varinterfacetype></config></freeradiusinterfaces>'
		. '</installedpackages></freesense>');
	mkdir($dir . '/state', 0700);
	$runtime = new RadiusRuntime(new FreeSense\System\PrivateServiceState($dir . '/state'), static fn(array $argv) => new FreeSense\System\CommandOutput(0, ''), $dir . '/raddb');
	$users = new UsersPage($store, $runtime);
	$edit = static fn(object $page, string $operation, array $fields) => $store->editDocument(fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));

	$values = $users->values();
	checkRad(count($values['rows']) === 2 && $values['rows'][0]['varusersusername'] === 'alice' && !array_key_exists('varuserspassword', $values['rows'][0])
		&& $values['rows'][0]['secretsSet'] === ['varuserspassword'], 'Users list without secrets.');
	checkRad(!str_contains(json_encode($users->values()), 's3cret'), 'No secret in the page values.');

	$invalid = $store->document();
	$invalid->getElementsByTagName('varclientip')->item(0)->textContent = "invalid\naddress";
	refusesRad(static fn() => RadiusRenderer::render($invalid), 'varclientip');
	$invalid = $store->document();
	$invalid->getElementsByTagName('varuserspassword')->item(0)->textContent = "two\nlines";
	refusesRad(static fn() => RadiusRenderer::render($invalid), 'varuserspassword');
	$rendered = RadiusRenderer::render($store->document());
	checkRad(str_contains($rendered['files']['users'], '"alice" Auth-Type := Reject'), 'A one-time password user is refused.');
	checkRad(count($rendered['warnings']) === 1 && str_contains($rendered['files']['users'], '"bob" Cleartext-Password := "pw"')
		&& str_contains($rendered['files']['users'], 'Reply-Message := "Hello"'), 'Bob is rendered with his reply items.');
	checkRad(str_contains($rendered['files']['clients.conf'], 'client "office"') && str_contains($rendered['files']['clients.conf'], 'ipaddr = 192.168.1.0/24')
		&& str_contains($rendered['files']['clients.conf'], 'secret = "nassecret"') && $rendered['listeners'] === 1, 'Client and listener.');
	checkRad(str_contains($rendered['files']['radiusd.conf'], 'port = 1812') && str_contains($rendered['files']['radiusd.conf'], 'server inner-tunnel'), 'radiusd.conf.');
	$masked = RadiusRenderer::render($store->document(), true)['files'];
	checkRad(!str_contains(implode("\n", $masked), 'nassecret') && !str_contains(implode("\n", $masked), 's3cret') && str_contains($masked['clients.conf'], RadiusRenderer::MASK), 'View Config masks secrets.');
	checkRad(!str_contains(json_encode((new ConfigPage($store, $runtime))->values()), 'nassecret'), 'View Config page values mask secrets.');

	// Saving a new user: validation, secret handling, preserved elements.
	$new = ['revision' => $values['revision'], 'varusersusername' => 'carol', 'varuserspassword' => 'pw3', 'varuserspasswordencryption' => 'Cleartext-Password',
		'description' => 'Test user', 'varusersframedipaddress' => '10.0.0.5', 'varusersframedipnetmask' => '255.255.255.0'];
	foreach ([['varuserspassword' => 'a"b'], ['description' => 'bad<>'], ['varusersframedipaddress' => '999.1.1.1'], ['varusersframedipnetmask' => '255.0.255.0'],
		['varusersexpiration' => 'Feb 30 2030'], ['varusersacctinteriminterval' => '30'], ['varusersreplyitemsadditionaloptions' => 'Exec-Program-Wait = "/bin/x"'],
		['varusersusername' => 'dave smith'], ['varuserstopadditionaloptions' => 'x%{exec:/bin/id}'], ['revision' => str_repeat('a', 64)]] as $bad) {
		refusesRad(fn() => $edit($users, 'save', $bad + $new), null);
		checkRad(count($users->values()['rows']) === 2, 'A refused save changes nothing.');
	}
	$edit($users, 'save', $new);
	$after = $users->values();
	checkRad(count($after['rows']) === 3 && $after['rows'][2]['varusersusername'] === 'carol', 'A user is added.');
	$doc = $store->document();
	checkRad(str_contains($doc->saveXML(), '<other>keep</other>') && str_contains($doc->saveXML(), '<varusersextra>keepme</varusersextra>')
		&& str_contains($doc->saveXML(), '<varusersmotpenable>on</varusersmotpenable>'), 'Unrelated and unedited elements are preserved.');
	// Editing without a password keeps it.
	$edit($users, 'save', ['revision' => $after['revision'], 'index' => 2, 'varusersusername' => 'carol', 'description' => 'Changed', 'varuserspasswordencryption' => 'Cleartext-Password']);
	checkRad(str_contains(RadiusRenderer::render($store->document())['files']['users'], '"carol" Cleartext-Password := "pw3"'), 'An empty password keeps the saved one.');
	$now = $users->values();
	$edit($users, 'move', ['revision' => $now['revision'], 'index' => 2, 'direction' => 'up']);
	checkRad($users->values()['rows'][1]['varusersusername'] === 'carol', 'Move up.');
	$now = $users->values();
	$edit($users, 'remove', ['revision' => $now['revision'], 'index' => 1]);
	checkRad(count($users->values()['rows']) === 2, 'Remove.');

	// Clients and interfaces rules.
	$clients = new ClientsPage($store, $runtime);
	$c = ['revision' => $clients->values()['revision'], 'varclientip' => '10.9.0.0/16', 'varclientipversion' => 'ipaddr', 'varclientshortname' => 'branch',
		'varclientsharedsecret' => 'x', 'varclientproto' => 'udp'];
	foreach ([['varclientsharedsecret' => str_repeat('a', 32)], ['varclientip' => '10.9.0.0/40'], ['varclientip' => '::1'], ['varclientshortname' => 'a b'], ['varclientshortname' => '']] as $bad) {
		refusesRad(fn() => $edit($clients, 'save', $bad + $c));
	}
	$edit($clients, 'save', $c);
	checkRad(count($clients->values()['rows']) === 2, 'Client added.');
	$interfaces = new InterfacesPage($store, $runtime);
	refusesRad(fn() => $edit($interfaces, 'save', ['revision' => $interfaces->values()['revision'], 'varinterfaceip' => 'nope', 'varinterfaceipversion' => 'ipaddr', 'varinterfaceport' => '1812', 'varinterfacetype' => 'auth']), 'varinterfaceip');

	// Settings: defaults and thread rules.
	$settings = new SettingsPage($store, $runtime);
	$s = $settings->values();
	checkRad(isset($s['varsettingsmaxrequests']) && $s['running'] === false, 'Settings page values.');
	refusesRad(fn() => $edit($settings, 'save', ['revision' => $s['revision'], 'varsettingsminspareservers' => '9', 'varsettingsmaxspareservers' => '3']));

	// Apply writes the files and certificates through the injected runner, without a daemon in this environment.
	refusesRad(fn() => $edit($users, 'apply', ['revision' => $users->values()['revision']]));
	checkRad(is_file($dir . '/raddb/radiusd.conf') && is_file($dir . '/raddb/clients.conf') && (fileperms($dir . '/raddb/clients.conf') & 0077) === 0, 'Files are written privately.');

	$registration = PackageRegistration::installed($port);
	checkRad(count($registration) === 10 && $registration['freeradius']->menu === 'Services' && $registration['freeradius-sql']->pagePath === '/services/freeradius/sql'
		&& isset($registration['freeradius']->commands['package.freeradius.remove']['confirmation']), 'All ten manifests register.');
} finally {
	$remove = static function (string $path) use (&$remove): void {
		foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			if (in_array(basename($file), ['.', '..'], true)) {
				continue;
			}
			is_dir($file) && !is_link($file) ? $remove($file) : @unlink($file);
		}
		@rmdir($path);
	};
	$remove($dir);
}
echo "FreeRADIUS pages, rules, rendering and registration verified.\n";
