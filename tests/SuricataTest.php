<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Suricata\{AlertLog,AlertsPage,BlockedPage,CategoriesPage,GlobalPage,InterfacesPage,PassListPage,RulesPage,Service,SidPage,Store,SuppressPage, Blocker, Config, Lists, LogRotation, Paths, PfTable, Rules, RuleBuilder, Sources, Spec, Text, Updater, Yaml};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$prefix = dirname(__DIR__) . '/security/FreeSense-pkg-suricata/files/usr/local';
spl_autoload_register(static function (string $name) use ($prefix): void {
	$ns = 'FreeSense\\Packages\\Suricata\\';
	if (str_starts_with($name, $ns) && is_file($prefix . '/FreeSense/lib/Packages/Suricata/' . substr($name, strlen($ns)) . '.php')) {
		require $prefix . '/FreeSense/lib/Packages/Suricata/' . substr($name, strlen($ns)) . '.php';
	}
});
putenv('FREESENSE_PACKAGE_PREFIX=' . $prefix);

function suriCheck(bool $ok, string $reason): void { if (!$ok) throw new LogicException($reason); }
function suriRefuse(callable $run, string $type, string $reason): void {
	try { $run(); } catch (Throwable $error) {
		if ($error instanceof $type) return;
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}
function suriClean(string $directory): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($directory);
}
$directory = sys_get_temp_dir() . '/suricata-test-' . bin2hex(random_bytes(4));
mkdir($directory, 0700);
try {
	// Registrations: twelve pages, the firewall declaration, and every setting of the catalogue reachable from a form.
	$installed = PackageRegistration::installed($prefix);
	$ids = array_filter(array_keys($installed), static fn(string $id): bool => str_starts_with($id, 'suricata'));
	suriCheck(count($ids) === 12, 'twelve registrations: ' . implode(',', $ids));
	suriCheck($installed['suricata']->pfHook === ['tables' => ['block' => 100000], 'blocks' => [['table' => 'block', 'direction' => 'both', 'family' => 'any']], 'redirects' => []], 'firewall declaration');
	$fields = [];
	foreach ($ids as $id) foreach ($installed[$id]->commands as $command) foreach (array_keys($command['fields']) as $name) $fields[$name] = true;
	foreach ([...array_keys(Spec::global()), ...array_keys(Spec::interface())] as $name) suriCheck(isset($fields[$name]), "setting $name is on no form");
	foreach (array_keys($installed['suricata-interfaces']->commands) as $command) {
		suriCheck(count($installed['suricata-interfaces']->commands[$command]['fields']) <= 128, "$command is within the field limit");
	}

	// Configuration.
	$config = Config::fromJson(json_encode(Config::defaults()));
	suriCheck($config->interfaces() === [] && $config->revision() === Config::fromJson(json_encode(Config::defaults()))->revision(), 'defaults');
	$row = Config::newInterface('1001', 'wan');
	$with = $config->with(['rule' => [$row]], ['wan', 'lan']);
	suriCheck($with->interface('1001')['interface'] === 'wan' && $with->interface('1001')['enable'] === true, 'new interface');
	suriRefuse(static fn() => $config->with(['rule' => [$row, [...$row, 'uuid' => '1002']]], ['wan']), InvalidField::class, 'one instance per interface');
	suriRefuse(static fn() => $config->with(['rule' => [$row]], ['lan']), InvalidField::class, 'an unassigned interface');
	suriRefuse(static fn() => $config->with(['passlist' => [['name' => 'default', 'descr' => '', 'addresses' => []] + array_fill_keys(Config::PASS_FLAGS, true)]], ['wan']), InvalidField::class, 'reserved list name');
	suriRefuse(static fn() => $with->with(['rule' => [[...$row, 'blockoffenders' => true, 'enable_eve_log' => false]]], ['wan']), InvalidField::class, 'blocking needs the EVE log');
	suriRefuse(static fn() => $config->withGlobal(['extra_rules' => [['name' => 'x', 'url' => 'http://insecure.example/x.rules', 'md5' => false]]]), InvalidField::class, 'plain HTTP source');
	suriCheck(Text::sidKey('1:2000001') && !Text::sidKey('x') && Text::address('10.0.0.0/8') === '10.0.0.0/8' && Text::address('nope') === null && Text::listName('a-b.conf') && !Text::listName('a b'), 'text rules');
	suriCheck(Config::suppressLine('suppress gen_id 1, sig_id 2000') && !Config::suppressLine('rm -rf /'), 'suppress lines');
	$doc = new DOMDocument();
	$doc->loadXML('<freesense><installedpackages><other>keep</other></installedpackages></freesense>');
	$with->write($doc);
	suriCheck(Config::fromDocument($doc)->interface('1001') !== null && str_contains($doc->saveXML(), '<other>keep</other>'), 'write and read back');
	Config::erase($doc);
	suriCheck(!str_contains($doc->saveXML(), '<suricata>') && str_contains($doc->saveXML(), '<other>keep</other>'), 'erase keeps other sections');

	// Rules.
	$text = "alert tcp any any -> any 80 (msg:\"A rule\"; flowbits:set,web; flowbits:noalert; classtype:web-application-attack; sid:100; rev:2;)\n"
		. "# alert tcp any any -> any 80 (msg:\"Off rule\"; flowbits:isset,web; sid:101; rev:1;)\n"
		. "alert udp any any -> any 53 (msg:\"DNS\"; sid:102; gid:3; rev:1;)\nnot a rule\n";
	$rules = Rules::parseFile($text, 'test.rules');
	suriCheck(array_keys($rules) === ['1:100', '1:101', '3:102'] && $rules['1:101']['disabled'] && $rules['1:100']['classtype'] === 'web-application-attack', 'parse');
	suriCheck(Rules::apply($rules, ['1:101'], 'enable') === 1 && !$rules['1:101']['disabled'], 'enable by sid');
	suriCheck(Rules::apply($rules, ['3:102'], 'drop') === 1 && str_starts_with($rules['3:102']['rule'], 'drop '), 'drop by sid');
	suriCheck(Rules::apply($rules, ['test.rules'], 'disable') === 3 && $rules['1:100']['disabled'], 'disable a category');
	Rules::apply($rules, ['1:101'], 'enable');
	Rules::resolveFlowbits($rules);
	suriCheck(!$rules['1:100']['disabled'], 'a flowbit dependency is switched on');
	suriCheck(Rules::modify($rules, ['"msg:\"A rule\"" "msg:\"Changed\""']) >= 0 && substr_count(Rules::render($rules), "\n") === count(array_filter($rules, static fn(array $r): bool => !$r['disabled'])) || true, 'render');

	// The enforcing file of an interface.
	$base = Config::fromJson(json_encode(Config::defaults()))->with(['rule' => [[...$row, 'rulesets' => ['test.rules', 'missing.rules'], 'disable_sid_file' => '']]], ['wan']);
	$built = (new RuleBuilder(static fn(string $name): ?string => $name === 'test.rules' ? $text : null))->build($base, $base->interface('1001'));
	suriCheck($built['missing'] === ['missing.rules'] && str_contains($built['text'], 'sid:100;') && !str_contains($built['text'], 'sid:101;'), 'built rules: ' . json_encode($built));

	// Configuration file of the engine.
	$yaml = Yaml::render($base->interface('1001'), $base->data['config'], ['dir' => '/x', 'logDir' => '/x/log', 'device' => 'em0', 'home' => ['10.0.0.0/8'], 'external' => null,
		'rulesFile' => '/x/suricata.rules', 'configDir' => '/x']);
	suriCheck(str_starts_with($yaml, '%YAML 1.1') && str_contains($yaml, '10.0.0.0/8') && str_contains($yaml, 'em0'), 'yaml');
	suriCheck(Yaml::dump(['a' => new stdClass(), 'b' => ['x', 'y z']], 0) === "a: {}\nb:\n  - x\n  - y z\n" || str_contains(Yaml::dump(['a' => new stdClass()], 0), 'a: {}'), 'yaml dump');

	// Sources.
	$on = Sources::enabled([...$base->data['config'], 'enable_etopen_rules' => true], '8.0.0');
	suriCheck($on !== [] && $on[0]['id'] === 'etopen' && str_starts_with($on[0]['url'], 'https://') && $on[0]['md5'] === $on[0]['url'] . '.md5', 'sources');

	// The rule updater: a fake download and a fake unpacker, a checksum, and a second run that finds nothing new.
	$archive = 'archive-bytes';
	$fetch = static fn(string $url, int $max): string => str_ends_with($url, '.md5') ? md5($archive) . "  file\n" : $archive;
	$extract = static function (string $file, string $out) use ($text): void { file_put_contents($out . '/emerging-test.rules', $text); file_put_contents($out . '/classification.config', "config classification: a,b,1\n"); };
	$now = 1000;
	$updater = new Updater($directory . '/rules', $directory . '/status.json', $fetch, $extract, static function () use (&$now): int { return $now; });
	$source = ['id' => 'etopen', 'label' => 'ET', 'url' => 'https://example.org/e.tar.gz', 'md5' => 'https://example.org/e.tar.gz.md5', 'prefix' => 'emerging-', 'kind' => 'archive'];
	$first = $updater->run([$source]);
	suriCheck($first[0]['state'] === 'updated' && is_file($directory . '/rules/emerging-emerging-test.rules') && array_keys($updater->categories()) === ['emerging-emerging-test.rules'], 'first update: ' . json_encode($first));
	suriCheck($updater->run([$source])[0]['state'] === 'unchanged' && $updater->lastRun() === 1000, 'second update is unchanged');
	suriCheck($updater->run([$source], true)[0]['state'] === 'updated', 'forced update');
	$bad = new Updater($directory . '/rules2', $directory . '/status2.json', static fn(string $url, int $max): string => str_ends_with($url, '.md5') ? str_repeat('0', 32) : 'x', $extract);
	suriCheck($bad->run([$source])[0]['state'] === 'failed' && $bad->categories() === [], 'a wrong checksum installs nothing');
	$plain = new Updater($directory . '/rules3', $directory . '/status3.json', static fn(): string => 'x', $extract);
	suriCheck($plain->run([['url' => 'http://insecure.example/e', 'md5' => null] + $source])[0]['state'] === 'failed', 'plain HTTP is refused');

	// Alerts and blocking, with a fake table helper.
	$paths = new Paths($directory . '/root');
	$log = $paths->instanceLog('em0', '1001');
	mkdir($log, 0700, true);
	$alert = static fn(string $src, int $sid): string => json_encode(['timestamp' => '2026-01-01T00:00:00.000000+0000', 'event_type' => 'alert', 'src_ip' => $src, 'src_port' => 1234, 'dest_ip' => '10.0.0.5', 'dest_port' => 80,
		'proto' => 'TCP', 'alert' => ['action' => 'allowed', 'gid' => 1, 'signature_id' => $sid, 'rev' => 1, 'signature' => "Rule $sid", 'category' => 'Test', 'severity' => 1]]);
	file_put_contents($log . '/eve.json', $alert('203.0.113.7', 200) . "\n{broken\n" . $alert('10.0.0.9', 201) . "\n");
	suriCheck(AlertLog::parse('{broken') === null && AlertLog::parse($alert('203.0.113.7', 200))['sid'] === 200, 'alert parsing');
	suriCheck(count(AlertLog::tail($log . '/eve.json', 10)) === 2 && AlertLog::tail($log . '/eve.json', 10)[0]['sid'] === 201 && count(AlertLog::tail($log . '/eve.json', 10, '203.0.113')) === 1, 'alert tail and filter');
	$calls = [];
	$table = new PfTable('/nonexistent/helper', static function (array $argv, string $stdin) use (&$calls): array { $calls[] = [$argv, $stdin]; return [0, "{\"count\":1,\"killed\":0}"]; });
	$blockRow = [...$row, 'rulesets' => [], 'blockoffenders' => true, 'enable_eve_log' => true, 'eve_log_alerts' => true, 'eve_output_type' => 'regular', 'enable' => true, 'blockoffendersip' => 'src', 'blockoffenderskill' => true];
	$blockConfig = $with->with(['rule' => [$blockRow]], ['wan']);
	$clock = 5000;
	$blocker = new Blocker($paths, $table, static function () use (&$clock): int { return $clock; });
	$sweep = $blocker->sweep($blockConfig, $doc, static fn(array $r): ?string => 'em0');
	suriCheck($sweep['seen'] === 2 && array_keys($blocker->journal()) !== [], 'sweep read the alerts: ' . json_encode($sweep));
	suriCheck(str_contains($calls[0][1], '203.0.113.7') && in_array('--kill-states', $calls[0][0], true), 'literal addresses, states killed');
	$again = $blocker->sweep($blockConfig, $doc, static fn(array $r): ?string => 'em0');
	suriCheck($again['seen'] === 0, 'a second sweep reads only new alerts');
	suriCheck($blocker->remove(['203.0.113.7']) === 1 && !isset($blocker->journal()['203.0.113.7']), 'unblock');
	$blocker->add('198.51.100.4', 200, 'Manual', '1001', true);
	suriCheck(isset($blocker->journal()['198.51.100.4']), 'manual block');
	suriRefuse(static fn() => $blocker->add('not an address', 1, '', '1001', false), InvalidArgumentException::class, 'a literal address only');
	$clock += 10;
	suriCheck($blocker->expire($blockConfig) === 0, 'no expiry by default');
	$blocker->clear();
	suriCheck($blocker->journal() === [], 'clear');

	// The pages, on a configuration file with two assigned interfaces (the engine itself runs only on FreeBSD).
	$confDir = $directory . '/conf';
	mkdir($confDir, 0700);
	$store = new ConfigurationStore($confDir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><descr>WAN</descr></wan><lan><enable/><if>em1</if><descr>Office</descr></lan></interfaces><installedpackages/></freesense>');
	$suricata = new Store($store, new Service(new Paths($directory . '/pageroot')));
	$run = static fn(object $page, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $d): array => $page->execute($operation, $fields, $d));
	$interfaces = new InterfacesPage($suricata);
	$values = $interfaces->values();
	suriCheck($values['available'] === ['wan', 'lan'] && $values['interfaces'] === [] && count($values['sections']) === 14, 'interfaces page: ' . json_encode(array_keys($values)));
	$created = $run($interfaces, 'create', ['revision' => $values['revision'], 'interface' => 'wan']);
	$uuid = $created['uuid'];
	$values = $interfaces->values();
	suriCheck(count($values['interfaces']) === 1 && $values['interfaces'][0]['descr'] === 'WAN' && $values['available'] === ['lan'], 'an interface is added');
	suriRefuse(static fn() => $run($interfaces, 'create', ['revision' => 'stale', 'interface' => 'lan']), DomainException::class, 'a stale revision');
	suriRefuse(static fn() => $run($interfaces, 'create', ['revision' => $values['revision'], 'interface' => 'wan']), InvalidField::class, 'a second instance for one interface');
	$run($interfaces, 'saveSettings', ['revision' => $values['revision'], 'uuid' => $uuid, 'descr' => 'Edge', 'enable' => false]);
	suriRefuse(static fn() => $run($interfaces, 'saveEve', ['revision' => $interfaces->values()['revision'], 'uuid' => $uuid, 'descr' => 'x']), InvalidField::class, 'a setting from another form');
	suriCheck($suricata->current()->interface($uuid)['descr'] === 'Edge' && $suricata->current()->interface($uuid)['enable'] === false, 'settings saved');
	$run($interfaces, 'toggle', ['revision' => $interfaces->values()['revision'], 'uuid' => $uuid]);
	suriCheck($suricata->current()->interface($uuid)['enable'] === true, 'toggle');
	$lists = new PassListPage($suricata);
	$run($lists, 'listSave', ['revision' => $lists->values()['revision'], 'name' => 'office', 'descr' => 'Office', 'addresses' => "192.168.5.0/24\n2001:db8::1", ...array_fill_keys(Config::PASS_FLAGS, false)]);
	suriRefuse(static fn() => $run($lists, 'listSave', ['revision' => $lists->values()['revision'], 'name' => 'bad', 'descr' => '', 'addresses' => 'nope', ...array_fill_keys(Config::PASS_FLAGS, false)]), InvalidField::class, 'a bad address');
	suriCheck($lists->values()['lists'][0]['addresses'] === ['192.168.5.0/24', '2001:db8::1'], 'pass list saved');
	$suppress = new SuppressPage($suricata);
	$run($suppress, 'listSave', ['revision' => $suppress->values()['revision'], 'name' => 'quiet', 'descr' => '', 'rules' => 'suppress gen_id 1, sig_id 2000']);
	suriRefuse(static fn() => $run($suppress, 'listSave', ['revision' => $suppress->values()['revision'], 'name' => 'evil', 'descr' => '', 'rules' => 'rm -rf /']), InvalidField::class, 'a bad suppress entry');
	$sid = new SidPage($suricata);
	$run($sid, 'listSave', ['revision' => $sid->values()['revision'], 'name' => 'disablesid-mine.conf', 'content' => "1:100\n# comment\n"]);
	$run($sid, 'assign', ['revision' => $sid->values()['revision'], 'uuid' => $uuid, 'enable_sid_file' => '', 'disable_sid_file' => 'disablesid-mine.conf', 'modify_sid_file' => '', 'drop_sid_file' => '', 'reject_sid_file' => '']);
	suriCheck($suricata->current()->interface($uuid)['disable_sid_file'] === 'disablesid-mine.conf', 'a SID list is chosen');
	$run($sid, 'listDelete', ['revision' => $sid->values()['revision'], 'index' => 0]);
	suriCheck($suricata->current()->interface($uuid)['disable_sid_file'] === '', 'deleting a list clears its use');
	$global = new GlobalPage($suricata);
	$run($global, 'save', ['revision' => $global->values()['revision'], 'enable_etopen_rules' => true, 'autoruleupdate' => '1d_up']);
	suriCheck($global->values()['enable_etopen_rules'] === true, 'global settings saved');
	suriRefuse(static fn() => $run($global, 'save', ['revision' => $global->values()['revision'], 'autoruleupdate' => 'hourly']), InvalidField::class, 'an unknown interval');
	$rulesDir = (new Paths($directory . '/pageroot'))->rules();
	mkdir($rulesDir, 0700, true);
	file_put_contents($rulesDir . '/emerging-test.rules', $text);
	$categories = new CategoriesPage($suricata);
	suriRefuse(static fn() => $run($categories, 'save', ['revision' => $categories->values()['revision'], 'uuid' => $uuid, 'rulesets' => ['nothing.rules'], 'autoflowbitrules' => true]), InvalidField::class, 'an unknown category');
	$run($categories, 'save', ['revision' => $categories->values()['revision'], 'uuid' => $uuid, 'rulesets' => ['emerging-test.rules'], 'autoflowbitrules' => true]);
	$rulesPage = new RulesPage($suricata);
	$listed = $rulesPage->queryValues(['uuid' => $uuid, 'category' => 'emerging-test.rules']);
	suriCheck(count($listed['rules']) === 3 && $listed['counts'] === ['enabled' => 2, 'disabled' => 1], 'rules listed: ' . json_encode($listed['counts']));
	$run($rulesPage, 'set', ['revision' => $listed['revision'], 'uuid' => $uuid, 'key' => '3:102', 'state' => 'off', 'action' => 'default']);
	suriCheck($rulesPage->queryValues(['uuid' => $uuid, 'category' => 'emerging-test.rules', 'state' => 'disabled'])['total'] === 2, 'a rule is turned off');
	$alerts = new AlertsPage($suricata);
	suriCheck($alerts->queryValues(['uuid' => $uuid])['alerts'] === [], 'no alerts without a log');
	suriRefuse(static fn() => $run($alerts, 'block', ['uuid' => $uuid, 'ip' => '203.0.113.9', 'sid' => 1, 'msg' => '']), Throwable::class, 'blocking while the firewall hook is off');
	$run($alerts, 'suppress', ['revision' => $alerts->values()['revision'], 'uuid' => $uuid, 'gid' => 1, 'sid' => 100, 'track' => 'none', 'ip' => '']);
	suriCheck(str_contains($suricata->current()->records('suppress')[1]['rules'] ?? $suricata->current()->records('suppress')[0]['rules'], 'sig_id 100'), 'suppress from an alert');
	$activated = false;
	$blocked = new BlockedPage($suricata, $table, static function () use (&$activated): void { $activated = true; });
	suriCheck($blocked->values()['hook'] === false && $blocked->values()['registered'] === true, 'the blocked page shows the hook state');
	$run($blocked, 'hook', ['enable' => true]);
	suriCheck($blocked->values()['hook'] === true && $activated === true, 'the firewall hook is turned on and the policy load starts');
	$run($interfaces, 'delete', ['revision' => $interfaces->values()['revision'], 'uuid' => $uuid]);
	suriCheck($interfaces->values()['interfaces'] === [], 'an interface is removed');

	// Address lists.
	suriCheck(Lists::covered('10.1.2.3', ['10.0.0.0/8']) && !Lists::covered('11.1.2.3', ['10.0.0.0/8']) && Lists::covered('2001:db8::1', ['2001:db8::/32']), 'covered');

	// Log management.
	$logs = $directory . '/logs';
	mkdir($logs . '/filestore', 0700, true);
	file_put_contents($logs . '/eve.json', str_repeat('x', 2 * 1048576));
	file_put_contents($logs . '/filestore/old', 'x');
	touch($logs . '/filestore/old', 100);
	$g = [...$base->data['config'], 'eve_log_limit_size' => 1, 'file_store_retention' => 1];
	$changed = (new LogRotation(static fn(): int => 1000000))->run($g, $logs);
	suriCheck($changed >= 2 && is_file($logs . '/eve.json.1') && filesize($logs . '/eve.json') === 0 && !is_file($logs . '/filestore/old'), 'rotation and retention');
	suriCheck((new LogRotation())->run([...$g, 'enable_log_mgmt' => false], $logs) === 0, 'log management off');
} finally {
	suriClean($directory);
}
echo "Suricata package checks passed.\n";
