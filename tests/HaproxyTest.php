<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Http\Packages\PackageRefused as HpRefusedGrant;
use FreeSense\Packages\Haproxy\{BackendsPage,Context,Editor,FilesPage,FrontendsPage,Manifest,Material,Raw,RawTrust,Renderer,Service,SettingsPage,Spec,StatsPage,Store,Templates,TemplatesPage};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-haproxy/files/usr/local/FreeSense/lib/Packages/Haproxy/';
spl_autoload_register(static function (string $name) use ($lib): void {
	$ns = 'FreeSense\\Packages\\Haproxy\\';
	if (str_starts_with($name, $ns) && is_file($lib . substr($name, strlen($ns)) . '.php')) require_once $lib . substr($name, strlen($ns)) . '.php';
});

function hpCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function hpRefuse(callable $run, string $type, string $reason, ?string $message = null): void {
	try { $run(); } catch (Throwable $error) {
		if ($error instanceof $type && ($message === null || $error->getMessage() === $message)) return;
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}
function hpIdentity(array $grants, string $name = 'alice', bool $readonly = false): ApiIdentity {
	$class = new ReflectionClass(ApiIdentity::class);
	$identity = $class->newInstanceWithoutConstructor();
	$class->getConstructor()->invoke($identity, $grants, [], $readonly, 'binding', $name, $name, true, false, null, false, true);
	return $identity;
}
function hpTree(string $dir): void {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $path) {
		if (basename($path) === '.' || basename($path) === '..') continue;
		is_dir($path) && !is_link($path) ? hpTree($path) : unlink($path);
	}
	if (is_dir($dir)) rmdir($dir);
}

// The shipped registrations are exactly what the Spec generates.
$shipped = dirname($lib, 4) . '/share/FreeSense/web-packages/';
foreach (array_keys(Spec::pages()) as $id) {
	hpCheck(file_get_contents($shipped . $id . '.json') === Manifest::json($id), "manifest $id differs from the Spec");
	hpCheck(strlen(Manifest::json($id)) < 65536, "manifest $id is too large");
}

// Rules shared by the editor.
hpCheck(Renderer::class !== '' && Spec::forms()['backends']['kind'] === 'list', 'spec loads');

$dir = sys_get_temp_dir() . '/freesense-haproxy-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$base = '<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>192.0.2.10</ipaddr><subnet>24</subnet></wan>'
		. '<lan><enable/><if>em1</if><descr>Office</descr><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<installedpackages><other><keep>yes</keep></other></installedpackages></freesense>';
	$store->save($base);
	$edit = static fn(callable $run) => $store->editDocument(static fn(DOMDocument $doc) => $run($doc));
	$read = static fn(): DOMDocument => $store->document();

	// Settings.
	$edit(static fn(DOMDocument $doc) => Editor::saveRecord($doc, ['enable' => true, 'maxconn' => '2000', 'loglevel' => 'info']));
	$global = Store::read($read(), 'global');
	hpCheck(($global['enable'] ?? '') === 'yes' && $global['maxconn'] === '2000', 'settings saved');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveRecord($doc, ['maxconn' => '0'])), InvalidField::class, 'maxconn 0');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveRecord($doc, ['loglevel' => 'loud'])), InvalidField::class, 'bad level');

	// Backends: ids are assigned and kept, names are unique.
	$web = ['name' => 'web', 'balance' => 'roundrobin', 'ha_servers' => [
		['name' => 'srv1', 'address' => '10.0.0.5', 'port' => '8080', 'weight' => '10', 'status' => 'active'],
		['name' => 'srv2', 'address' => '10.0.0.6', 'port' => '8080', 'status' => 'active']]];
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', $web));
	$backends = Store::read($read(), 'backends');
	hpCheck(count($backends) === 1 && ctype_digit($backends[0]['id']) && ctype_digit($backends[0]['ha_servers'][0]['id']) && $backends[0]['ha_servers'][0]['id'] !== $backends[0]['ha_servers'][1]['id'], 'ids assigned');
	$ids = [$backends[0]['id'], $backends[0]['ha_servers'][0]['id']];
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 0] + $web + ['retries' => '3']));
	$again = Store::read($read(), 'backends')[0];
	hpCheck($again['id'] === $ids[0] && $again['ha_servers'][0]['id'] === $ids[1] && $again['retries'] === '3', 'ids are kept on save');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', $web)), InvalidField::class, 'duplicate backend name');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['name' => 'bad', 'ha_servers' => [['name' => 'x', 'address' => '10.0.0.1']]])), InvalidField::class, 'short server name');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['name' => 'bad', 'ha_servers' => [['name' => 'xx', 'address' => 'not an address!']]])), InvalidField::class, 'bad address');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['name' => 'stat', 'stats_enabled' => true])), InvalidField::class, 'stats needs uri');

	// Frontends with ACLs and actions.
	$other = ['name' => 'api', 'ha_servers' => [['name' => 'api1', 'address' => 'api.example', 'port' => '443', 'ssl' => true]]];
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', $other));
	$front = ['name' => 'www', 'status' => 'active', 'type' => 'http', 'a_extaddr' => [['extaddr' => 'wan_ipv4', 'extaddr_port' => '80,8080']],
		'backend_serverpool' => 'web', 'ha_acls' => [['name' => 'is_api', 'expression' => 'host_starts_with', 'value' => 'api.']],
		'a_actionitems' => [['action' => 'use_backend', 'p1' => 'api', 'acl' => 'is_api']]];
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'frontends', $front));
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'frontends', $front)), InvalidField::class, 'duplicate frontend');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'frontends', ['name' => 'x1', 'type' => 'http', 'backend_serverpool' => 'missing'])), InvalidField::class, 'missing backend');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'frontends', ['name' => 'x2', 'type' => 'http', 'ha_acls' => [['name' => 'a', 'expression' => 'host_starts_with', 'value' => 'x']]])), InvalidField::class, 'short acl name');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'frontends', ['name' => 'x3', 'type' => 'http', 'a_extaddr' => [['extaddr' => 'wan_ipv4', 'extaddr_port' => 'a b']]])), InvalidField::class, 'bad port');

	// The rendering.
	$service = new Service($dir . '/etc', $dir . '/test', $dir . '/state', null, null, null, static fn(string $host, string $type): array => []);
	$rendered = $service->render($read(), '/usr/local/etc/freesense-haproxy');
	$config = preg_replace('/[ 	]+/', ' ', $rendered->config);
	foreach (['global', 'maxconn 2000', 'frontend www', 'bind 192.0.2.10:80', 'bind 192.0.2.10:8080', 'mode http', 'acl is_api var(txn.txnhost) -m beg -i api.', 'use_backend api_ipvANY if is_api',
		'default_backend web_ipvANY', 'backend web_ipvANY', 'balance roundrobin', 'server srv1 10.0.0.5:8080', 'weight 10', 'server srv2 10.0.0.6:8080', 'backend api_ipvANY', 'retries 3'] as $needle) {
		hpCheck(str_contains(preg_replace('/ +
/', "
", str_replace(' if  is_api ', ' if is_api', $config)), $needle), "haproxy.cfg lacks: $needle\n" . $config);
	}
	hpCheck(!str_contains($config, "\ndaemon") && $rendered->config === $service->render($read(), '/usr/local/etc/freesense-haproxy')->config, 'the rendering is deterministic and runs in the foreground');

	// Reference rules: used objects are not deleted; renames follow.
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::removeEntry($doc, 'backends', 1)), InvalidField::class, 'backend in use');
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 1, 'name' => 'apis'] + $other));
	$moved = Store::read($read(), 'frontends')[0];
	hpCheck($moved['a_actionitems'][0]['p1'] === 'apis', 'a renamed backend is renamed in the actions of the frontends');
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 0, 'name' => 'webs'] + $web));
	hpCheck(Store::read($read(), 'frontends')[0]['backend_serverpool'] === 'webs', 'a renamed backend is renamed in the default backend');

	// Entry commands.
	$edit(static fn(DOMDocument $doc) => Editor::copyEntry($doc, 'frontends', 0));
	$copies = Store::read($read(), 'frontends');
	hpCheck(count($copies) === 2 && $copies[1]['name'] === 'www_copy' && $copies[1]['status'] === 'disabled', 'a copied frontend starts disabled');
	$edit(static fn(DOMDocument $doc) => Editor::moveEntry($doc, 'frontends', 1, 'up'));
	hpCheck(Store::read($read(), 'frontends')[0]['name'] === 'www_copy', 'move up');
	$edit(static fn(DOMDocument $doc) => Editor::toggleFrontend($doc, 0));
	hpCheck(Store::read($read(), 'frontends')[0]['status'] === 'active', 'toggle');
	$edit(static fn(DOMDocument $doc) => Editor::removeEntry($doc, 'frontends', 0));
	hpCheck(count(Store::read($read(), 'frontends')) === 1, 'frontend removed');
	$edit(static fn(DOMDocument $doc) => Editor::copyEntry($doc, 'backends', 0));
	$copied = Store::read($read(), 'backends');
	hpCheck(count($copied) === 3 && !in_array($copied[2]['id'], [$copied[0]['id'], $copied[1]['id']], true), 'a copied backend gets new ids');

	// Files and their references.
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'files', ['name' => 'Err503', 'content' => Templates::ERRORFILE]));
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'files', ['name' => 'Err503', 'content' => 'x'])), InvalidField::class, 'duplicate file');
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'files', ['name' => '1bad', 'content' => 'x'])), InvalidField::class, 'file name rule');
	$edit(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 0, 'name' => 'webs', 'errorfiles' => [['errorcode' => '503', 'errorfile' => 'Err503']]] + $web));
	hpRefuse(static fn() => $edit(static fn(DOMDocument $doc) => Editor::removeEntry($doc, 'files', 0)), InvalidField::class, 'file in use');
	$withFile = $service->render($read(), '/x');
	hpCheck(str_contains(preg_replace('/\s+/', ' ', $withFile->config), 'errorfile 503 /x/') && array_any(array_keys($withFile->files), static fn(string $name): bool => str_contains($name, 'Err503') || str_contains($name, 'err')), 'error file is rendered');

	// Unrelated configuration survives every save.
	$final = $read();
	hpCheck((string)$final->getElementsByTagName('hostname')->item(0)?->textContent === 'fw' && (string)$final->getElementsByTagName('keep')->item(0)?->textContent === 'yes', 'other sections are untouched');

	// A configuration of the pinned 1.2 package is read as it is.
	$legacy = '<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><ipaddr>192.0.2.10</ipaddr><subnet>24</subnet></wan></interfaces><installedpackages><haproxy><enable/>'
		. '<maxconn>1500</maxconn><ha_pools><item><name>old</name><id>101</id><balance>leastconn</balance><ha_servers><item><name>one</name><address>10.9.9.9</address><port>80</port><id>102</id><status>active</status></item></ha_servers></item></ha_pools>'
		. '<ha_backends><item><name>oldfront</name><status>active</status><type>http</type><backend_serverpool>old</backend_serverpool><a_extaddr><item><extaddr>wan_ipv4</extaddr><extaddr_port>80</extaddr_port></item></a_extaddr></item></ha_backends></haproxy></installedpackages></freesense>';
	$old = new DOMDocument();
	$old->loadXML($legacy);
	hpCheck(Store::read($old, 'global')['maxconn'] === '1500' && Store::read($old, 'backends')[0]['id'] === '101' && Store::read($old, 'frontends')[0]['name'] === 'oldfront', 'a 1.2 section is read');
	$legacyConfig = $service->render($old, '/x')->config;
	$legacyConfig = preg_replace('/[ 	]+/', ' ', $legacyConfig);
	hpCheck(str_contains($legacyConfig, 'server one 10.9.9.9:80') && str_contains($legacyConfig, 'bind 192.0.2.10:80') && str_contains($legacyConfig, 'balance leastconn'), "a 1.2 section renders
" . $legacyConfig);
	$before = $old->saveXML();
	mkdir($dir . '/legacy', 0700);
	$legacyStore = new ConfigurationStore($dir . '/legacy');
	$legacyStore->save($legacy);
	$legacyStore->editDocument(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 0, 'name' => 'old', 'balance' => 'leastconn', 'ha_servers' => [['name' => 'one', 'address' => '10.9.9.9', 'port' => '80', 'status' => 'active']]]));
	hpCheck(Store::read($legacyStore->document(), 'backends')[0]['id'] === '101' && Store::read($legacyStore->document(), 'backends')[0]['ha_servers'][0]['id'] === '102', 'imported ids are kept');

	// The service writes, checks and restarts; a rejected configuration changes nothing.
	$log = [];
	$running = false;
	$checks = 0;
	$checkedConfig = '';
	$lookups = 0;
	$fake = new Service($dir . '/etc', $dir . '/test', $dir . '/state/server-state', static function (string $file) use (&$checks, &$log, &$checkedConfig): array {
		$checks++;
		$log[] = 'check ' . (is_file($file) ? 'file' : 'missing');
		$checkedConfig = (string)file_get_contents($file);
		return [str_contains($checkedConfig, 'global') ? 0 : 1, 'fine'];
	}, static function (string $verb) use (&$log, &$running) {
		$log[] = $verb;
		if ($verb === 'start') $running = true;
		if ($verb === 'stop') $running = false;
		return $verb === 'pid' ? ($running ? 4242 : null) : null;
	}, static fn(string $command): ?string => str_starts_with($command, 'show servers state') ? "1\n# be_id be_name srv_id srv_name\n" : '', static function (string $host, string $type) use (&$lookups): array {
		if ($type !== 'A') return [];
		return ['192.0.2.' . ++$lookups];
	});
	$result = $fake->apply($read());
	hpCheck(is_file($dir . '/etc/haproxy.cfg') && !is_dir($dir . '/test') && $running && in_array('check file', $log, true) && $result['notice'] === null, 'apply wrote, checked and started');
	hpCheck($lookups === 1 && str_contains($checkedConfig, '192.0.2.1:443')
		&& str_contains((string)file_get_contents($dir . '/etc/haproxy.cfg'), '192.0.2.1:443'), 'install uses the backend addresses from the parser check');
	hpCheck(((fileperms($dir . '/etc/haproxy.cfg') ?: 0) & 0077) === 0 || DIRECTORY_SEPARATOR === '\\', 'files are private');
	$fake->apply($read());
	hpCheck(is_file($dir . '/state/server-state'), 'the server states are saved before a restart');
	$oldConfig = file_get_contents($dir . '/etc/haproxy.cfg');
	$oldState = file_get_contents($dir . '/state/server-state');
	file_put_contents($dir . '/etc/old-only', 'previous generation');
	$rejectStart = true;
	$unstable = new Service($dir . '/etc', $dir . '/test', $dir . '/state/server-state', static fn(): array => [0, ''],
		static function (string $verb) use (&$rejectStart, &$running): ?int {
			if ($verb === 'start' && $rejectStart) {
				$rejectStart = false;
				$running = false;
				throw new RuntimeException('fixture start failure');
			}
			if ($verb === 'start') $running = true;
			if ($verb === 'stop') $running = false;
			return $verb === 'pid' && $running ? 4242 : null;
		}, static fn(): ?string => null, static fn(): array => []);
	hpRefuse(static fn() => $unstable->apply($read(), true), RuntimeException::class, 'start failure', 'fixture start failure');
	hpCheck($running && file_get_contents($dir . '/etc/haproxy.cfg') === $oldConfig && is_file($dir . '/etc/old-only')
		&& file_get_contents($dir . '/state/server-state') === $oldState, 'failed forced activation restored the running generation and server state');
	$unstable->apply($read(), true);
	hpCheck(!is_file($dir . '/etc/old-only') && !is_file($dir . '/state/server-state') && !is_dir($dir . '/etc.rollback'), 'retry installed only the new generation');
	$fake->apply($read(), true);
	hpCheck(!is_file($dir . '/state/server-state'), 'a forced restart forgets the server states');
	$broken = new Service($dir . '/etc2', $dir . '/test2', $dir . '/state2/server-state', static fn(): array => [1, "[ALERT] bad\n"], static function (string $verb) use (&$log) {
		$log[] = 'broken ' . $verb;
		return null;
	}, static fn(): ?string => null, static fn(): array => []);
	hpRefuse(static fn() => $broken->apply($read()), PackageRefused::class, 'a rejected configuration', 'HAProxy rejected the configuration.');
	hpCheck(!is_dir($dir . '/etc2') && !in_array('broken start', $log, true), 'a rejected configuration is not installed or started');
	$off = $read();
	$store->editDocument(static fn(DOMDocument $doc) => Editor::saveRecord($doc, ['maxconn' => '2000']));
	$result = $fake->apply($store->document());
	hpCheck(!$running && str_contains($result['message'], 'switched off'), 'apply with the switch off stops HAProxy');
	unset($off);

	// Transparent client addresses and the notice.
	$store->editDocument(static fn(DOMDocument $doc) => Editor::saveRecord($doc, ['enable' => true]));
	$store->editDocument(static fn(DOMDocument $doc) => Editor::saveEntry($doc, 'backends', ['id' => 1, 'name' => 'apis', 'transparent_clientip' => true] + $other));
	hpCheck($fake->apply($store->document())['notice'] !== null, 'the missing return rules are reported');

	// Pages.
	$page = new SettingsPage($store, $fake);
	$values = $page->values();
	hpCheck(isset($values['forms']['global']['fields']['maxconn']) && $values['master'] === true && is_string($values['revision']), 'settings page values');
	hpRefuse(static fn() => $store->editDocument(static fn(DOMDocument $doc) => $page->execute('saveGlobal', ['revision' => str_repeat('0', 64)], $doc)), DomainException::class, 'stale revision');
	$store->editDocument(static fn(DOMDocument $doc) => $page->execute('saveGlobal', ['revision' => $page->values()['revision'], 'maxconn' => '3000', 'enable' => true], $doc));
	hpCheck(Store::read($store->document(), 'global')['maxconn'] === '3000', 'settings page saves');
	$fronts = new FrontendsPage($store, $fake);
	$listed = $fronts->values();
	hpCheck(count($listed['forms']['frontends']['data']) === 1 && $listed['forms']['frontends']['toggle'] === 'toggleFrontends' && $listed['suggestions']['backend'] !== [], 'frontends page values');
	$store->editDocument(static fn(DOMDocument $doc) => $fronts->execute('toggleFrontends', ['revision' => $fronts->values()['revision'], 'id' => 0], $doc));
	hpCheck(Store::read($store->document(), 'frontends')[0]['status'] === 'disabled', 'the toggle command works');
	$applied = $store->editDocument(static fn(DOMDocument $doc) => $fronts->execute('apply', ['revision' => $fronts->values()['revision']], $doc));
	hpCheck(is_string($applied['message']), 'apply command');
	hpRefuse(static fn() => $store->editDocument(static fn(DOMDocument $doc) => $fronts->execute('nonsense', ['revision' => $fronts->values()['revision']], $doc)), InvalidArgumentException::class, 'unknown command');
	hpCheck((new BackendsPage($store, $fake))->values()['catalog']['actions']['use_backend']['fields'] !== [] && count((new FilesPage($store, $fake))->values()['forms']['files']['data']) === 1, 'other pages');

	// Templates.
	$templates = new TemplatesPage($store);
	$tv = $templates->values();
	hpCheck(count($tv['templates']) === 3 && isset($tv['interfaces']['wan_ipv4']), 'templates page values');
	$store->editDocument(static fn(DOMDocument $doc) => $templates->execute('createDomains', ['revision' => $templates->values()['revision'], 'interface' => 'wan_ipv4'], $doc));
	$names = array_column(Store::read($store->document(), 'frontends'), 'name');
	hpCheck(in_array('example_multipledomains', $names, true) && in_array('example_multipledomains_forum', $names, true), 'the domains example is added');
	hpCheck(str_contains($service->render($store->document(), '/x')->config, 'frontend example_multipledomains'), 'the domains example renders');
	$again = $store->editDocument(static fn(DOMDocument $doc) => $templates->execute('createErrorfile', ['revision' => $templates->values()['revision']], $doc));
	hpCheck(in_array('ExampleErrorfile', array_column(Store::read($store->document(), 'files'), 'name'), true) && isset($again['saved']), 'the error file example is added');
	$twice = $store->editDocument(static fn(DOMDocument $doc) => $templates->execute('createErrorfile', ['revision' => $templates->values()['revision']], $doc));
	hpCheck(!isset($twice['saved']), 'the error file example is added once');
	hpRefuse(static fn() => $store->editDocument(static fn(DOMDocument $doc) => $templates->execute('createStats', ['revision' => $templates->values()['revision'], 'certificate' => ''], $doc)), InvalidField::class, 'stats needs a certificate');

	// Stats.
	$csv = "# pxname,svname,qcur,qmax,scur,smax,slim,stot,bin,bout,dreq,dresp,ereq,econ,eresp,status,weight,act,bck,chkfail,chkdown,lastchg,downtime,check_status,rate\n"
		. "www,FRONTEND,,,3,10,2000,55,100,200,0,0,0,,,OPEN,,,,,,,,,1\nwebs_ipvANY,srv1,0,0,1,4,,20,10,20,,0,,0,0,UP,10,1,0,0,0,300,0,L4OK,0\nwebs_ipvANY,BACKEND,0,0,1,4,200,20,10,20,0,0,,0,0,UP,10,1,0,,0,300,0,,0\n";
	$parsed = StatsPage::parseStat($csv);
	hpCheck(count($parsed['frontends']) === 1 && count($parsed['backends']) === 1 && $parsed['servers'][0]['svname'] === 'srv1' && $parsed['servers'][0]['status'] === 'UP', 'show stat is parsed');
	hpCheck(StatsPage::parseTables("# table: web, type: ip, size:1024, used:3\n# table: x, type: string, size:5, used:0\n")['web']['used'] === '3', 'show table is parsed');
	$commands = [];
	$stats = new StatsPage($store, new Service($dir . '/etc', $dir . '/test', $dir . '/state', null, static fn(string $verb) => $verb === 'pid' ? 7 : null,
		static function (string $command) use (&$commands, $csv): ?string {
			$commands[] = $command;
			return match (true) { $command === 'show stat' => $csv, str_starts_with($command, 'show table') => "# table: web, type: ip, size:1024, used:3\n", default => '' };
		}));
	$sv = $stats->queryValues([]);
	hpCheck($sv['running'] && count($sv['servers']) === 1 && isset($sv['tables']['web']), 'stats values');
	hpRefuse(static fn() => $stats->queryValues(['view' => 'table', 'table' => 'x; shutdown']), InvalidArgumentException::class, 'unknown table');
	$store->editDocument(static fn(DOMDocument $doc) => $stats->execute('setServer', ['backend' => 'webs_ipvANY', 'server' => 'srv1', 'action' => 'disable'], $doc));
	hpCheck(in_array('disable server webs_ipvANY/srv1', $commands, true), 'server disable command');
	hpRefuse(static fn() => $store->editDocument(static fn(DOMDocument $doc) => $stats->execute('setServer', ['backend' => 'a b', 'server' => 'x', 'action' => 'disable'], $doc)), InvalidArgumentException::class, 'bad backend name');
	hpCheck(Service::safeCommand('show info') && !Service::safeCommand("show info\nshutdown sessions"), 'control commands are one line');

	// Certificates: a chain and names come from the certificate manager.
	hpCheck((new Material())->certificate('nope') === '' && (new Material())->names('nope', false) === [], 'unknown certificate is empty');
	hpCheck(Context::fromDocument($store->document())->choices('interface') !== [], 'interfaces are offered');

	// Raw directives and Lua: a separate strong grant, confirmed content only, never from an import.
	hpCheck(isset(PrivilegeCatalog::STRONG[Raw::GRANT]) && PrivilegeCatalog::standard()->known(Raw::GRANT) && PrivilegeCatalog::standard()->warning(Raw::GRANT) !== null, 'the strong grant is in the catalogue');
	hpCheck(Raw::GRANT === \FreeSense\Http\Packages\RawGate::grantFor('page-services-haproxy') && (new RawTrust())->gate()->grant === Raw::GRANT, 'HAProxy uses the shared gate and its derived grant');
	$ordinary = hpIdentity(['page-system-restapi-keys', 'page-services-haproxy']);
	$all = hpIdentity(['page-system-restapi-keys', 'page-services-haproxy', ...array_filter(PrivilegeCatalog::standard()->ids(), static fn(string $id): bool => str_starts_with($id, 'page-') && !isset(PrivilegeCatalog::STRONG[$id])), 'page-all']);
	$holder = hpIdentity(['page-system-restapi-keys', 'page-services-haproxy', Raw::GRANT]);
	hpCheck(!$ordinary->holdsStrong(Raw::GRANT) && !$all->holdsStrong(Raw::GRANT) && $holder->holdsStrong(Raw::GRANT) && !hpIdentity(['page-system-restapi-keys', Raw::GRANT], 'ro', true)->holdsStrong(Raw::GRANT), 'only an explicit grant holds it');
	hpCheck(!$holder->holdsStrong('page-services-haproxy'), 'only strong grants are answered');
	$wildcard = (new ReflectionMethod(LocalPrivileges::class, 'withAdministrator'));
	$pdoc = new DOMDocument();
	$pdoc->loadXML('<freesense><system><user><name>root</name><scope>system</scope><uid>0</uid></user></system></freesense>');
	$expanded = $wildcard->invoke(null, new DOMXPath($pdoc), $pdoc->getElementsByTagName('user')->item(0), '0', []);
	hpCheck(in_array('page-system-generalsetup', $expanded, true) && !in_array(Raw::GRANT, $expanded, true), 'the administrator expansion leaves the strong grant out');

	$rawDir = $dir . '/raw';
	mkdir($rawDir, 0700);
	$rawStore = new ConfigurationStore($rawDir);
	$rawStore->save($base);
	$trustFile = $rawDir . '/trust.json';
	$trust = new RawTrust($trustFile);
	$noop = static fn(string $verb) => null;
	$rawService = new Service($dir . '/rawetc', $dir . '/rawtest', $dir . '/rawstate/server-state', null, $noop, null, static fn(): array => [], $trust);
	$settings = static fn(?ApiIdentity $who) => ($who === null ? new SettingsPage($rawStore, $rawService, $trust) : (new SettingsPage($rawStore, $rawService, $trust))->forIdentity($who));
	$pageFor = static fn(string $class, ?ApiIdentity $who) => ($who === null ? new $class($rawStore, $rawService, $trust) : (new $class($rawStore, $rawService, $trust))->forIdentity($who));
	$run = static fn(object $page, string $operation, array $fields) => $rawStore->editDocument(static fn(DOMDocument $doc) => $page->execute($operation, ['revision' => $page::revision($doc)] + $fields, $doc));
	$rawBackend = ['name' => 'rb', 'ha_servers' => [['name' => 'rs1', 'address' => '10.0.0.7', 'port' => '80', 'status' => 'active', 'advanced' => 'send-proxy-v2']], 'advanced_backend' => 'http-reuse always'];
	$rawFront = ['name' => 'rf', 'status' => 'active', 'type' => 'http', 'a_extaddr' => [['extaddr' => 'wan_ipv4', 'extaddr_port' => '8081', 'extaddr_advanced' => 'tfo']], 'backend_serverpool' => 'rb',
		'advanced' => 'http-request deny', 'a_actionitems' => [['action' => 'custom', 'p1' => 'http-request set-header X-A 1']]];
	$lua = ['name' => 'hello', 'type' => 'luascript', 'content' => "core.log(core.info, 'hi')\n"];
	$mark = static fn(string $text): bool => str_contains(preg_replace('/\s+/', ' ', $rawService->render($rawStore->document(), '/x')->config), $text);

	// Without the grant the fields are not saved, and Lua files are refused.
	$run($settings($ordinary), 'saveGlobal', ['enable' => true, 'maxconn' => '100', 'advanced' => "lua-load /etc/passwd\n"]);
	hpCheck(!isset(Store::read($rawStore->document(), 'global')['advanced']), 'an ordinary save ignores the global pass-through text');
	$run($pageFor(BackendsPage::class, $ordinary), 'saveBackends', $rawBackend);
	$stored = Store::read($rawStore->document(), 'backends')[0];
	hpCheck(!isset($stored['advanced_backend']) && !isset($stored['ha_servers'][0]['advanced']), 'an ordinary save ignores the backend pass-through text');
	hpRefuse(static fn() => $run($pageFor(FilesPage::class, $ordinary), 'saveFiles', $lua), InvalidField::class, 'Lua file without the grant');
	hpRefuse(static fn() => $run($pageFor(FilesPage::class, null), 'saveFiles', $lua), InvalidField::class, 'Lua file without an identity');
	hpRefuse(static fn() => $run($pageFor(FilesPage::class, $all), 'saveFiles', ['name' => 'w', 'type' => 'writetodisk', 'content' => 'x']), InvalidField::class, 'file written to disk with page-all only');
	hpRefuse(static fn() => $run($settings($ordinary), 'confirmAdvanced', []), HpRefusedGrant::class, 'confirmation without the grant');

	// With the grant they are stored, confirmed by the holder, and rendered.
	$run($settings($holder), 'saveGlobal', ['enable' => true, 'maxconn' => '100', 'advanced' => "tune.bufsize 32768\n"]);
	hpCheck(Store::read($rawStore->document(), 'global')['advanced'] === "tune.bufsize 32768\n", 'a holder saves the pass-through text');
	hpCheck($trust->confirmedBy() === 'alice' && $mark('tune.bufsize 32768'), 'content a holder adds to a trusted state is confirmed by that holder and rendered');
	$run($pageFor(BackendsPage::class, $holder), 'saveBackends', ['id' => 0] + $rawBackend);
	$run($pageFor(FilesPage::class, $holder), 'saveFiles', $lua);
	$run($pageFor(FrontendsPage::class, $holder), 'saveFrontends', $rawFront);
	hpCheck($mark('lua-load') && $mark('http-reuse always') && $mark('send-proxy-v2') && $mark('http-request deny') && $mark('http-request set-header X-A 1') && $mark(' tfo'), 'a holder who works on confirmed content keeps it confirmed');

	// An ordinary save keeps the stored raw content and does not take the confirmation away.
	$run($pageFor(BackendsPage::class, $ordinary), 'saveBackends', ['id' => 0, 'name' => 'rb', 'retries' => '4', 'advanced_backend' => 'tune.evil 1', 'ha_servers' => [['name' => 'rs1', 'address' => '10.0.0.7', 'port' => '80', 'status' => 'active', 'advanced' => 'evil']]]);
	$kept = Store::read($rawStore->document(), 'backends')[0];
	hpCheck($kept['retries'] === '4' && $kept['advanced_backend'] === 'http-reuse always' && $kept['ha_servers'][0]['advanced'] === 'send-proxy-v2', 'an ordinary save keeps the stored raw values');
	$run($pageFor(FrontendsPage::class, $ordinary), 'saveFrontends', ['id' => 0, 'a_actionitems' => [['action' => 'custom', 'p1' => 'http-request set-header X-B 2'], ['action' => 'custom', 'p1' => 'http-request set-header X-A 1']]] + $rawFront);
	$keptFront = Store::read($rawStore->document(), 'frontends')[0];
	hpCheck(count($keptFront['a_actionitems']) === 1 && $keptFront['a_actionitems'][0]['p1'] === 'http-request set-header X-A 1', 'an ordinary save cannot add a custom action but keeps the stored one');
	hpCheck($mark('http-reuse always') && !$mark('X-B'), 'the confirmed content is still rendered after an ordinary save');
	hpRefuse(static fn() => $run($pageFor(FilesPage::class, $ordinary), 'saveFiles', ['id' => 0, 'name' => 'hello', 'type' => 'luascript', 'content' => 'x']), InvalidField::class, 'changing a Lua file');
	$run($pageFor(FilesPage::class, $ordinary), 'removeFiles', ['id' => 0]);
	hpCheck($mark('http-reuse always') && !$mark('lua-load'), 'removing raw content is allowed and keeps the rest confirmed');

	// A restored or imported configuration carries content but not the confirmation: it is stored, listed, and not rendered.
	$importDir = $dir . '/raw-import';
	mkdir($importDir, 0700);
	$importStore = new ConfigurationStore($importDir);
	$importStore->save($rawStore->document()->saveXML());
	$importTrust = new RawTrust($importDir . '/trust.json');
	$importService = new Service($dir . '/impetc', $dir . '/imptest', $dir . '/impstate/server-state', null, $noop, null, static fn(): array => [], $importTrust);
	$imported = $importService->render($importStore->document(), '/x');
	$importedText = preg_replace('/\s+/', ' ', $imported->config);
	hpCheck(!str_contains($importedText, 'http-reuse') && !str_contains($importedText, 'tune.bufsize') && !str_contains($importedText, 'send-proxy-v2') && !str_contains($importedText, 'tfo')
		&& !str_contains($importedText, 'X-A') && !str_contains($importedText, 'lua-load') && array_filter($imported->files, static fn(string $name): bool => str_starts_with($name, 'luascript_'), ARRAY_FILTER_USE_KEY) === [], 'imported raw content is not rendered');
	hpCheck(array_any($imported->issues, static fn(string $issue): bool => str_contains($issue, 'not confirmed')) && Store::read($importStore->document(), 'global')['advanced'] === "tune.bufsize 32768\n", 'it stays stored and is reported');
	hpCheck(str_contains($importedText, 'backend rb') && str_contains($importedText, 'server rs1 10.0.0.7:80'), 'the typed parts of an imported configuration still render');
	$importPage = (new SettingsPage($importStore, $importService, $importTrust))->forIdentity($holder);
	hpCheck($importPage->values()['advanced']['present'] === true && $importPage->values()['advanced']['confirmed'] === false, 'the page reports content waiting for confirmation');
	// A holder's ordinary save of something else does not confirm it.
	$importHolder = static fn(object $page, string $operation, array $fields) => $importStore->editDocument(static fn(DOMDocument $doc) => $page->execute($operation, ['revision' => $page::revision($doc)] + $fields, $doc));
	$importHolder($importPage, 'saveGlobal', ['enable' => true, 'maxconn' => '200', 'advanced' => "tune.bufsize 32768\n"]);
	hpCheck(!str_contains(preg_replace('/\s+/', ' ', $importService->render($importStore->document(), '/x')->config), 'tune.bufsize'), 'a holder save does not confirm content that was waiting');
	hpRefuse(static fn() => $importHolder((new SettingsPage($importStore, $importService, $importTrust))->forIdentity($ordinary), 'confirmAdvanced', []), HpRefusedGrant::class, 'confirmation by an ordinary user');
	$importHolder($importPage, 'confirmAdvanced', []);
	hpCheck(str_contains(preg_replace('/\s+/', ' ', $importService->render($importStore->document(), '/x')->config), 'tune.bufsize 32768'), 'a holder confirms the imported content explicitly');
	// A forged or stale trust file does not confirm other content.
	file_put_contents($importDir . '/trust.json', json_encode(['digest' => str_repeat('a', 64), 'by' => 'mallory', 'at' => 1]));
	hpCheck(!$importTrust->trusted(Service::data($importStore->document())), 'a trust record for other content confirms nothing');

	// The renderer refuses raw content by itself unless told it is confirmed.
	$direct = Service::data($rawStore->document());
	$closed = (new Renderer($direct, Context::fromDocument($rawStore->document()), new Material(), '/x', null))->render();
	hpCheck(!str_contains($closed->config, 'http-reuse') && $closed->issues !== [], 'the renderer fails closed by default');
	$open = (new Renderer($direct, Context::fromDocument($rawStore->document()), new Material(), '/x', null, rawConfirmed: true))->render();
	hpCheck(str_contains($open->config, 'http-reuse always'), 'the renderer writes confirmed content');
	hpCheck(Raw::items(Raw::strip($direct)) === [], 'strip removes every raw item');

	// Transparent proxying keeps the worker as root (client-address binding needs it) but stays chrooted and in group 80; the raw gate still holds.
	$transparent = (new Renderer(['global' => [], 'frontends' => [], 'backends' => [['name' => 't', 'transparent_clientip' => 'yes']], 'files' => []], new Context(), new Material(), '/x', null))->render()->config;
	hpCheck(!str_contains($transparent, "uid\t\t\t80") && str_contains($transparent, "gid\t\t\t80") && str_contains($transparent, 'chroot'), 'transparent mode drops nothing but the user id');
} finally {
	hpTree($dir);
}
echo "HaproxyTest ok\n";
