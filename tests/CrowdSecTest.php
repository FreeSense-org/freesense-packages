<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Packages\{PackageHookSettings,PackageTables};
use FreeSense\Http\Packages\{PackageRefused,PackageRegistration};
use FreeSense\Packages\CrowdSec\{AlertsPage,CollectionsPage,CrowdSecCli,CrowdSecFirewall,CrowdSecService,CrowdSecSettings,CrowdSecState,DecisionsPage,SettingsPage};
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$prefix = dirname(__DIR__) . '/security/FreeSense-pkg-CrowdSec/files/usr/local';
spl_autoload_register(static function (string $name) use ($prefix): void {
	$ns = 'FreeSense\\Packages\\CrowdSec\\';
	if (str_starts_with($name, $ns) && is_file($prefix . '/FreeSense/lib/Packages/CrowdSec/' . substr($name, strlen($ns)) . '.php')) {
		require $prefix . '/FreeSense/lib/Packages/CrowdSec/' . substr($name, strlen($ns)) . '.php';
	}
});
putenv('FREESENSE_PACKAGE_PREFIX=' . $prefix);

function csCheck(bool $ok, string $reason): void { if (!$ok) throw new LogicException($reason); }
function csRefuse(callable $run, string $type, string $reason, ?string $field = null): void {
	try { $run(); } catch (Throwable $error) {
		if ($error instanceof $type && ($field === null || ($error instanceof InvalidField && $error->field === $field))) return;
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}
function csClean(string $directory): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($directory);
}

// The registration: four pages, one firewall declaration with a package-owned table and an inbound block, a write-only token.
$installed = PackageRegistration::installed($prefix);
foreach (['crowdsec', 'crowdsec-decisions', 'crowdsec-alerts', 'crowdsec-collections'] as $id) csCheck(isset($installed[$id]), "registration $id");
csCheck(array_keys($installed['crowdsec']->commands) === ['package.crowdsec.save', 'package.crowdsec.enroll'], 'crowdsec operations');
csCheck($installed['crowdsec']->commands['package.crowdsec.enroll']['fields']['token']['sensitive'] === true, 'the token is write-only');
csCheck($installed['crowdsec']->pfHook === ['tables' => ['decisions' => 100000], 'blocks' => [['table' => 'decisions', 'direction' => 'in', 'family' => 'any']], 'redirects' => []],
	'firewall declaration: ' . json_encode($installed['crowdsec']->pfHook));
csCheck($installed['crowdsec-decisions']->pagePath === '/status/crowdsec' && $installed['crowdsec']->pagePath === '/services/crowdsec', 'page paths');
csCheck(array_keys($installed['crowdsec-decisions']->queryFields) === ['origin'] && array_keys($installed['crowdsec-collections']->commands) === ['package.crowdsec-collections.install', 'package.crowdsec-collections.remove'], 'other registrations');
foreach (['pkg-plist', 'Makefile'] as $file) {
	$text = (string)file_get_contents(dirname($prefix, 3) . '/' . $file);
	foreach (glob($prefix . '/{FreeSense/lib/Packages/CrowdSec,share/FreeSense/web-packages,share/FreeSense/lang/crowdsec,www/assets/packages/*}/*', GLOB_BRACE) as $path) {
		if (!is_file($path)) continue;
		csCheck(str_contains($text, substr($path, strlen($prefix) + 1)), "$file lacks " . substr($path, strlen($prefix) + 1));
	}
}

// Settings: the 1.2 elements, byte-for-byte for everything else.
$old = new DOMDocument();
$old->loadXML('<freesense><installedpackages><crowdsec><enable>on</enable></crowdsec><other>keep</other></installedpackages></freesense>');
$imported = CrowdSecSettings::fromDocument($old);
csCheck($imported->enable && !$imported->community, 'a 1.2 configuration is read');
$none = new DOMDocument();
$none->loadXML('<freesense><system/></freesense>');
csCheck(!CrowdSecSettings::fromDocument($none)->enable, 'default is off');
(new CrowdSecSettings(false, true))->write($old);
csCheck(str_contains($old->saveXML(), '<other>keep</other>') && !CrowdSecSettings::fromDocument($old)->enable && CrowdSecSettings::fromDocument($old)->community, 'write keeps other sections');
$bad = new DOMDocument();
$bad->loadXML('<freesense><installedpackages><crowdsec><enable>maybe</enable></crowdsec></installedpackages></freesense>');
csRefuse(static fn() => CrowdSecSettings::fromDocument($bad), RuntimeException::class, 'an unknown saved value');
csCheck((new CrowdSecSettings(true))->revision() !== (new CrowdSecSettings(false))->revision() && (new CrowdSecSettings(true, true))->revision() !== (new CrowdSecSettings(true))->revision(), 'revision follows settings');

// cscli: output reduced, never called while the engine is stopped, arguments fixed.
$calls = [];
$replies = [];
$runner = static function (array $argv) use (&$calls, &$replies): CommandOutput {
	$calls[] = array_slice($argv, 3);
	foreach ($replies as $needle => $reply) if (str_contains(implode(' ', $argv), $needle)) return new CommandOutput($reply[0], $reply[1]);
	return new CommandOutput(0, '');
};
$alive = true;
$cli = new CrowdSecCli($runner, static function () use (&$alive): bool { return $alive; });
$replies['decisions list'] = [0, json_encode([['id' => 1, 'decisions' => [['id' => 11, 'value' => '203.0.113.7', 'scope' => 'Ip', 'type' => 'ban', 'origin' => 'crowdsec', 'scenario' => 'ssh-bf', 'duration' => '3h59m'],
	['ID' => 12, 'Value' => '198.51.100.0/24', 'Scope' => 'Range', 'Type' => 'ban', 'Origin' => 'cscli', 'Scenario' => 'manual', 'Duration' => '1h']]],
	['id' => 13, 'value' => '2001:db8::5', 'scope' => 'Ip']])];
$rows = $cli->decisions();
csCheck($calls[0] === ['decisions', 'list', '--limit', '0', '-o', 'json'], 'decisions arguments: ' . json_encode($calls[0]));
csCheck(count($rows) === 3 && $rows[1]['id'] === '12' && $rows[1]['scope'] === 'Range' && $rows[1]['origin'] === 'cscli' && $rows[2]['value'] === '2001:db8::5' && $rows[2]['type'] === '', 'both cscli shapes are flattened: ' . json_encode($rows));
$cli->decisions(true);
csCheck(in_array('--all', $calls[1], true), 'community adds --all');
$replies['decisions list'] = [0, 'null'];
csCheck($cli->decisions() === [], 'null means no decisions');
$replies['decisions list'] = [1, ''];
csCheck($cli->decisions() === null, 'a failing cscli is not "no decisions"');
$alive = false;
$before = count($calls);
csCheck($cli->decisions() === null && $cli->alerts() === null && $cli->metrics() === [] && $cli->deleteDecision('5') === false && count($calls) === $before, 'nothing asks a stopped engine');
$alive = true;
$replies['alerts list'] = [0, json_encode([['id' => 4, 'scenario' => 'ssh-bf', 'events_count' => 6, 'created_at' => '2026-12-05T10:00:00Z', 'simulated' => false,
	'source' => ['scope' => 'Ip', 'value' => '203.0.113.7', 'cn' => 'DK', 'as_name' => 'Example AS'], 'decisions' => [['id' => 1]]]])];
$alerts = $cli->alerts();
csCheck($alerts === [['id' => '4', 'scenario' => 'ssh-bf', 'source' => '203.0.113.7', 'scope' => 'Ip', 'country' => 'DK', 'asn' => 'Example AS', 'events' => 6,
	'created' => '2026-12-05T10:00:00Z', 'decisions' => 1, 'simulated' => false]], 'alerts reduced');
$replies['collections list'] = [0, json_encode(['collections' => [['name' => 'crowdsecurity/linux', 'status' => 'enabled', 'local_version' => '0.2', 'description' => 'Linux']]])];
$replies['parsers list'] = [0, json_encode([['name' => 'crowdsecurity/sshd-logs', 'status' => 'enabled', 'version' => '2.0', 'description' => '']])];
csCheck($cli->hub('collections')[0] === ['name' => 'crowdsecurity/linux', 'status' => 'enabled', 'version' => '0.2', 'description' => 'Linux'] && $cli->hub('parsers')[0]['version'] === '2.0', 'hub shapes');
csRefuse(static fn() => $cli->hub('bouncers'), LogicException::class, 'an unknown hub kind');
$replies['version'] = [0, "time=x\nversion: v1.7.8-freebsd-abc\nCodename: alpha\n"];
csCheck($cli->version() === 'v1.7.8-freebsd-abc', 'version');
$replies['metrics'] = [0, "Local API\n  x 1\n"];
csCheck($cli->metrics() === ['Local API', '  x 1'], 'metrics lines');
csCheck($cli->deleteDecision('12') && end($calls) === ['decisions', 'delete', '--id', '12'], 'delete arguments');
foreach (['', 'abc', '1; rm', '-1', '12345678901234567890'] as $id) csRefuse(static fn() => $cli->deleteDecision($id), LogicException::class, "decision id $id");
csCheck($cli->enroll('abcdefghij1234') && end($calls) === ['console', 'enroll', 'abcdefghij1234'], 'enroll arguments');
foreach (['short', 'has space 1234567', "tok\nen123456789", '--help-me-now'] as $token) csRefuse(static fn() => $cli->enroll($token), LogicException::class, "token $token");
$calls = [];
csCheck($cli->change('collections', 'install', 'crowdsecurity/freebsd') && $calls === [['hub', 'update'], ['collections', 'install', 'crowdsecurity/freebsd']], 'install refreshes the hub first');
foreach (['linux', '../x/y', 'a/b/c', '--force/x', 'a b/c', ''] as $name) csRefuse(static fn() => $cli->change('collections', 'install', $name), LogicException::class, "item $name");
csRefuse(static fn() => $cli->change('collections', 'purge', 'a/b'), LogicException::class, 'unknown verb');

// The addresses pf may block: exactly what the root helper accepts, so one odd decision never refuses the whole list.
$decisions = array_map(static fn(string $v, string $s = 'Ip'): array => ['value' => $v, 'scope' => $s],
	['203.0.113.7', '203.0.113.7', '198.51.100.0/24', '2001:db8::5', '2001:db8:abcd::/48', '127.0.0.1', '10.0.0.0/4', '1.0.0.0/4', '224.0.0.1', 'fe80::1', '::ffff:1.2.3.4', 'example.com', '1.2.3.4 ', '0.0.0.0', 'FR', '192.0.2.1'],
	['Ip', 'Ip', 'Range', 'Ip', 'Range', 'Ip', 'Range', 'Range', 'Ip', 'Ip', 'Ip', 'Ip', 'Ip', 'Ip', 'Country', 'AS']);
$use = CrowdSecFirewall::addresses($decisions);
csCheck($use['addresses'] === ['198.51.100.0/24', '2001:db8::5', '2001:db8:abcd::/48', '203.0.113.7'] && $use['skipped'] === 11, 'filtered addresses: ' . json_encode($use));
csCheck((new PackageTables($prefix))->validate($use['addresses']) === $use['addresses'], 'the helper accepts the list');
$many = [];
for ($i = 0; $i < PackageTables::MAX_CALL + 5; $i++) $many[] = ['value' => long2ip(0x0B000000 + $i), 'scope' => 'Ip'];
$capped = CrowdSecFirewall::addresses($many);
csCheck(count($capped['addresses']) === PackageTables::MAX_CALL && $capped['skipped'] === 5, 'the table cap is respected');

$directory = realpath(sys_get_temp_dir()) . '/freesense-crowdsec-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<installedpackages><other>preserve</other></installedpackages></freesense>');
	$spawns = 0;
	$filled = [];
	$alive = false;
	$service = new CrowdSecService(null, new CrowdSecFirewall(static function (array $a) use (&$filled): void { $filled[] = $a; }), new CrowdSecState($directory . '/state'),
		static function () use (&$spawns): void { $spawns++; }, $cli, false, static function () use (&$alive): bool { return $alive; });
	$page = new SettingsPage($store, $service);
	$edit = static fn(object $p, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $doc): array => $p->execute($operation, $fields, $doc));

	$first = $page->values();
	csCheck($first['enable'] === false && $first['status'] === ['state' => 'unavailable', 'running' => false] && $first['decisions'] === null && $first['table'] === 'decisions'
		&& $first['firewall'] === null && $page->serviceState() === 'unavailable', 'fresh page');
	csRefuse(static fn() => $edit($page, 'save', ['revision' => str_repeat('0', 64), 'enable' => true, 'community' => false]), DomainException::class, 'a stale revision');
	csCheck($spawns === 0 && !str_contains($store->read(), '<crowdsec>'), 'a refused save changes nothing');
	$result = $edit($page, 'save', ['revision' => $first['revision'], 'enable' => true, 'community' => true]);
	$xml = $store->read();
	csCheck($result['saved'] === true && $spawns === 1 && str_contains($xml, '<other>preserve</other>') && CrowdSecSettings::fromDocument($store->document()) == new CrowdSecSettings(true, true), 'save writes the elements and starts the firewall job');
	$hook = PackageHookSettings::fromDocument($store->document())->packages;
	csCheck(array_keys($hook) === ['crowdsec'] && array_diff_key($hook['crowdsec'], ['declaration' => 1]) === ['enable' => true, 'redirects' => []] && ($hook['crowdsec']['declaration']['blocks'] ?? []) !== [], 'the firewall choice is saved with the settings: ' . json_encode($hook));
	$compiled = PackageHook::fromDocument($store->document(), $prefix);
	csCheck($compiled !== null && str_contains($compiled->blocks(), 'block drop in quick from <' . FreeSense\Firewall\Packages\PackageHookDeclaration::tableName('crowdsec', 'decisions') . '> to any'), 'the compiler renders the block');
	$edit($page, 'save', ['revision' => $page->values()['revision'], 'enable' => false, 'community' => false]);
	csCheck(PackageHook::fromDocument($store->document(), $prefix) === null && PackageHookSettings::fromDocument($store->document())->packages['crowdsec']['enable'] === false, 'disabling withdraws the block');
	// Enrollment: the token is checked before anything runs.
	foreach (['', 'short', 'bad token value', str_repeat('a', 600)] as $token) {
		csRefuse(static fn() => $edit($page, 'enroll', ['token' => $token]), InvalidField::class, "token '$token'", 'token');
	}
	csRefuse(static fn() => $edit($page, 'enroll', ['token' => 'abcdefghij1234']), PackageRefused::class, 'enrollment off the appliance');

	// Sync: replaces the table from the decisions, keeps it while the engine is stopped, reports a failure.
	$enabled = new CrowdSecSettings(true, true);
	$native = new CrowdSecService(null, new CrowdSecFirewall(static function (array $a) use (&$filled): void { $filled[] = $a; }), new CrowdSecState($directory . '/state'), null, $cli, true, static function () use (&$alive): bool { return $alive; });
	$replies['decisions list'] = [0, json_encode([['value' => '203.0.113.7', 'scope' => 'Ip'], ['value' => 'FR', 'scope' => 'Country']])];
	$filled = [];
	csCheck($native->sync($enabled)['message'] === 'idle' && $filled === [], 'a stopped engine leaves the table alone');
	$alive = true;
	csCheck($native->sync(new CrowdSecSettings(false))['message'] === 'idle' && $filled === [], 'a disabled package leaves the table alone');
	$run = $native->sync($enabled);
	csCheck($run === ['ok' => true, 'count' => 1, 'skipped' => 1, 'message' => ''] && $filled === [['203.0.113.7']], 'sync fills the table: ' . json_encode($run));
	$replies['decisions list'] = [0, 'null'];
	$native->sync($enabled);
	csCheck(end($filled) === [], 'no decisions empties the table');
	$replies['decisions list'] = [1, ''];
	$filled = [];
	$fail = $native->sync($enabled);
	csCheck($fail['ok'] === false && $filled === [], 'an unreadable engine keeps the table');
	$broken = new CrowdSecService(null, new CrowdSecFirewall(static function (array $a): void { throw new RuntimeException('The CrowdSec table could not be filled.'); }), new CrowdSecState($directory . '/state'), null, $cli, true, static fn(): bool => true);
	$replies['decisions list'] = [0, '[]'];
	csCheck($broken->sync($enabled)['ok'] === false, 'a helper failure is reported');
	if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
		$job = (new CrowdSecState($directory . '/state'))->read();
		csCheck($job['sync']['ok'] === false && $job['firewall'] === null && is_int($job['sync']['time']), 'the state file keeps the last result');
		(new CrowdSecState($directory . '/state'))->record('firewall', ['ok' => true, 'message' => '']);
		csCheck((new CrowdSecState($directory . '/state'))->read()['firewall']['ok'] === true && (new CrowdSecState($directory . '/state'))->read()['sync']['ok'] === false, 'both results are kept');
		csRefuse(static fn() => (new CrowdSecState($directory . '/state'))->record('other', []), LogicException::class, 'an unknown job');
	}

	// Decisions page: filter by origin, removal.
	$replies['decisions list'] = [0, json_encode([['decisions' => [['id' => 1, 'value' => '203.0.113.7', 'scope' => 'Ip', 'type' => 'ban', 'origin' => 'crowdsec', 'scenario' => 'ssh-bf', 'duration' => '1h'],
		['id' => 2, 'value' => '198.51.100.9', 'scope' => 'Ip', 'type' => 'captcha', 'origin' => 'cscli', 'scenario' => 'manual', 'duration' => '2h'],
		['id' => 3, 'value' => '203.0.113.8', 'scope' => 'Ip', 'type' => 'ban', 'origin' => 'crowdsec', 'scenario' => 'ssh-bf', 'duration' => '3h']]]])];
	$decisionsPage = new DecisionsPage($store, new CrowdSecService(null, null, null, null, $cli, false, static fn(): bool => true));
	$view = $decisionsPage->values();
	csCheck($view['total'] === 3 && $view['scenarios'] === 2 && $view['origins'] === ['crowdsec' => 2, 'cscli' => 1] && count($view['rows']) === 3 && !$view['failed'], 'decisions view');
	$filtered = $decisionsPage->queryValues(['origin' => 'cscli']);
	csCheck(count($filtered['rows']) === 1 && $filtered['rows'][0]['id'] === '2' && $filtered['total'] === 3, 'origin filter');
	$replies['decisions delete'] = [0, ''];
	csCheck($edit($decisionsPage, 'delete', ['id' => '2']) === ['deleted' => true] && end($calls) === ['decisions', 'delete', '--id', '2'], 'delete runs');
	foreach (['', 'x', '1 2', '-3'] as $id) csRefuse(static fn() => $edit($decisionsPage, 'delete', ['id' => $id]), InvalidField::class, "id $id", 'id');
	$replies['decisions delete'] = [1, ''];
	csRefuse(static fn() => $edit($decisionsPage, 'delete', ['id' => '2']), PackageRefused::class, 'a refused removal');
	$stopped = new DecisionsPage($store, new CrowdSecService(null, null, null, null, $cli, false, static fn(): bool => false));
	csCheck($stopped->values()['running'] === false && $stopped->values()['rows'] === [], 'stopped engine, no rows');
	csRefuse(static fn() => $edit($stopped, 'delete', ['id' => '2']), PackageRefused::class, 'removal while stopped');
	csRefuse(static fn() => $edit($decisionsPage, 'purge', []), LogicException::class, 'unknown operation');

	// Alerts and collections.
	$alertsPage = new AlertsPage(new CrowdSecService(null, null, null, null, $cli, false, static fn(): bool => true));
	csCheck(count($alertsPage->values()['rows']) === 1 && $alertsPage->values()['failed'] === false, 'alerts page');
	$hub = new CollectionsPage(new CrowdSecService(null, null, null, null, $cli, false, static fn(): bool => false));
	csCheck($hub->values()['available'] === false, 'hub is unavailable off the appliance');
	$hubNative = new CollectionsPage(new CrowdSecService(null, null, null, null, $cli, true, static fn(): bool => false));
	$view = $hubNative->values();
	csCheck($view['available'] && $view['collections'][0]['name'] === 'crowdsecurity/linux' && $view['parsers'][0]['name'] === 'crowdsecurity/sshd-logs', 'collections view');
	csRefuse(static fn() => $edit($hubNative, 'install', ['name' => '--force']), InvalidField::class, 'bad collection name', 'name');
	csRefuse(static fn() => $edit($hub, 'install', ['name' => 'crowdsecurity/freebsd']), PackageRefused::class, 'install off the appliance');
	$calls = [];
	csCheck($edit($hubNative, 'install', ['name' => 'crowdsecurity/freebsd']) === ['changed' => true] && $calls[1] === ['collections', 'install', 'crowdsecurity/freebsd'], 'install through the page');
	$replies['collections remove'] = [1, ''];
	csRefuse(static fn() => $edit($hubNative, 'remove', ['name' => 'crowdsecurity/linux']), PackageRefused::class, 'a failed removal');
	csRefuse(static fn() => $edit($hubNative, 'upgrade', ['name' => 'crowdsecurity/linux']), LogicException::class, 'unknown operation');
	// The unrelated section survived all of it.
	csCheck(str_contains($store->read(), '<other>preserve</other>'), 'unrelated sections kept');
} finally {
	csClean($directory);
}
echo "CrowdSec package checks passed.\n";
