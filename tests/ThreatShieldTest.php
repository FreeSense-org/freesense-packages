<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\ThreatShield\{AdGuardYaml,AllowlistPage,ClientsPage,FeedCatalog,FeedUpdater,ListsPage,RulesPage,SettingsPage,ShieldApi,ShieldConfig,ShieldStore,ShieldText,StatusPage};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/security/FreeSense-pkg-ThreatShield/files/usr/local/FreeSense/lib/Packages/ThreatShield/';
spl_autoload_register(static function (string $name) use ($lib): void {
	$ns = 'FreeSense\\Packages\\ThreatShield\\';
	if (str_starts_with($name, $ns) && is_file($lib . substr($name, strlen($ns)) . '.php')) require $lib . substr($name, strlen($ns)) . '.php';
});

function shieldCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function shieldRefuse(callable $run, string $type, string $reason): void {
	try { $run(); } catch (Throwable $error) {
		if ($error instanceof $type) return;
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}

// Pure text rules.
shieldCheck(ShieldText::domain('||Example.COM^') === 'example.com' && ShieldText::domain('https://a.example.org/x') === 'a.example.org'
	&& ShieldText::domain('*.example.org') === 'example.org' && ShieldText::domain('not a domain') === null && ShieldText::domain('') === null, 'domain normalisation');
shieldCheck(ShieldText::allowRules([['domain' => 'a.org', 'subdomains' => true, 'enabled' => true], ['domain' => 'b.org', 'subdomains' => false, 'enabled' => true],
	['domain' => 'c.org', 'subdomains' => true, 'enabled' => false]]) === ['@@||a.org^$important', '@@|b.org^$important'], 'allow rules');
shieldCheck(ShieldText::allowedBy([['domain' => 'a.org', 'subdomains' => true]], 'x.a.org') === 0 && ShieldText::allowedBy([['domain' => 'a.org', 'subdomains' => false]], 'x.a.org') === null, 'allowedBy');
shieldCheck(ShieldText::clientId('192.168.1.5') && ShieldText::clientId('10.0.0.0/8') && ShieldText::clientId('laptop.lan') && !ShieldText::clientId('10.0.0.0/33') && !ShieldText::clientId('a b'), 'client ids');
shieldCheck(ShieldText::upstream('https://dns.quad9.net/dns-query') && ShieldText::upstream('tls://1.1.1.1') && ShieldText::upstream('[/lan/]192.168.1.1:53') && ShieldText::upstream('9.9.9.9')
	&& !ShieldText::upstream('ftp://x') && !ShieldText::upstream('nonsense'), 'upstreams');
shieldCheck(ShieldText::yaml("a\"b\n") === '"a\\"b\\n"', 'yaml quoting');
shieldCheck(ShieldText::ruleKind('@@||a^') === 'allow' && ShieldText::ruleKind('! x') === 'comment' && ShieldText::ruleKind('127.0.0.1 a.b') === 'hosts' && ShieldText::ruleKind('||a^') === 'block', 'rule kinds');

// Feed catalogue and levels.
$normal = FeedCatalog::defaults();
shieldCheck(count($normal) === 4, 'default lists are the normal level: ' . count($normal));
$aggressive = FeedCatalog::applyLevel([...$normal, ['id' => 'deadbeef', 'name' => 'Own', 'url' => 'https://own.example/list.txt', 'enabled' => true, 'category' => 'Custom', 'kind' => 'block', 'preset' => '']], 'aggressive');
$enabledPresets = array_column(array_filter($aggressive, static fn(array $f): bool => $f['enabled'] && $f['preset'] !== ''), 'preset');
shieldCheck(in_array('hagezi_proplus', $enabledPresets, true) && !in_array('hagezi_light', $enabledPresets, true) && array_any($aggressive, static fn(array $f): bool => $f['id'] === 'deadbeef' && $f['enabled']), 'aggressive level');

// A configuration with every setting renders an AdGuard Home file.
$data = ShieldConfig::defaults();
$data['enable'] = true;
$data['allowlist'] = [AllowlistPage::entry('trusted.example', true, '', 'manual', 1)];
$data['rewrites'] = [['domain' => '*.home.lan', 'answer' => '192.168.1.10', 'enabled' => true]];
$data['custom_rules'] = "||ads.example^\n! note";
$data['blocked_services'] = ['youtube'];
$data['clients'] = [['name' => 'Kids', 'ids' => ['192.168.1.50'], 'filtering' => 'on', 'blocked_services' => ['discord'], 'schedule_enable' => true,
	'schedule_tz' => 'Local', 'schedule_days' => [['day' => 'mon', 'start' => '16:00', 'end' => '20:30']]]];
$yaml = (new AdGuardYaml($data, '/var/db/threatshield/data/userfilters', ['0.0.0.0'], 'office.lan', 5335))->render();
foreach (['port: 53', '- "0.0.0.0"', '127.0.0.1:3000', '[/office.lan/]127.0.0.1:5335', '- "@@||trusted.example^$important"', '- "||use-application-dns.net^"',
	'- "||ads.example^"', 'domain: "*.home.lan"', '    - name: "Kids"', 'start: 16h', 'end: 20h30m', 'enabled: true', 'schema_version: 34', 'filters_update_interval: 24',
	'protection_enabled: true', '- "youtube"', 'cache_size: 4194304', 'interval: 2160h'] as $needle) {
	shieldCheck(str_contains($yaml, $needle), "yaml lacks $needle");
}
$paused = (new AdGuardYaml($data, '/f', [], 'lan', 5335, 1893456000))->render();
shieldCheck(str_contains($paused, 'protection_enabled: false') && str_contains($paused, '2030-01-01T00:00:00Z'), 'pause is written');
$proxy = (new AdGuardYaml(['dns_coordination_mode' => 'proxy'] + $data, '/f', ['127.0.0.1'], 'lan'))->render();
shieldCheck(str_contains($proxy, 'port: 5354') && !str_contains($proxy, '5335'), 'proxy mode listens on 5354 and has no resolver upstream');
shieldCheck(AdGuardYaml::bindHosts(['dns_coordination_mode' => 'primary', 'interfaces' => ['lan']] + $data, ['lan' => ['192.168.1.1']]) === ['127.0.0.1', '192.168.1.1'], 'listener addresses');

// Pages against a temporary configuration (the filter itself is native and not started here).
$dir = sys_get_temp_dir() . '/freesense-threatshield-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if><descr>Office</descr></lan></interfaces>'
		. '<installedpackages><preserve>yes</preserve></installedpackages></freesense>');
	$shield = new ShieldStore($store);
	$edit = static fn(object $page, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));
	$settings = new SettingsPage($shield);
	$first = $settings->values();
	shieldCheck(!$first['configured'] && !$first['enable'] && $first['status']['state'] !== 'running' && $first['roleLabels'] === ['wan' => 'WAN', 'lan' => 'Office'], 'fresh state');
	$fields = array_intersect_key(ShieldConfig::defaults(), array_flip(SettingsPage::FIELDS));
	$save = static fn(array $change) => $edit($settings, 'save', $change + $fields + ['revision' => $settings->values()['revision']]);
	// A stale revision is a conflict, not a silent overwrite.
	shieldRefuse(static fn() => $edit($settings, 'save', $fields + ['revision' => str_repeat('0', 64)]), DomainException::class, 'stale revision');
	foreach ([['listen_port' => 0], ['http_port' => 53], ['dns_coordination_mode' => 'bridge'], ['interfaces' => ['opt9']], ['upstreams' => 'nonsense'], ['upstreams' => ''],
		['bootstrap_dns' => 'dns.example'], ['blocking_mode' => 'custom_ip'], ['blocking_ipv6' => '1.2.3.4'], ['cache_ttl_min' => 10, 'cache_ttl_max' => 5],
		['rate_limit_whitelist' => 'abc'], ['health_test_domain' => 'a b'], ['enable' => true, 'listen_port' => 5353], ['querylog_retention' => '5'],
		['cache_size' => 0], ['rate_limit_subnet_len_ipv4' => 33]] as $bad) {
		shieldRefuse(static fn() => $save($bad), InvalidField::class, json_encode($bad));
	}
	shieldCheck($settings->values()['revision'] === $first['revision'], 'a refused save wrote a draft');
	$save(['enable' => true, 'interfaces' => ['lan'], 'blocking_mode' => 'custom_ip', 'blocking_ipv4' => '192.168.1.200', 'upstreams' => "tls://1.1.1.1\n9.9.9.9"]);
	$now = $settings->values();
	shieldCheck($now['configured'] && $now['enable'] && $now['interfaces'] === ['lan'] && $now['blocking_ipv4'] === '192.168.1.200', 'settings saved');
	// Unrelated sections stay as they were.
	shieldCheck(str_contains($store->read(), '<preserve>yes</preserve>'), 'unrelated sections kept');
	// A resolver on the same port blocks primary mode.
	$store->editDocument(static function (DOMDocument $doc): void {
		$unbound = $doc->documentElement->appendChild($doc->createElement('unbound'));
		$unbound->appendChild($doc->createElement('enable'));
	});
	shieldRefuse(static fn() => $save(['enable' => true]), InvalidField::class, 'resolver on port 53 in primary mode');
	$save(['dns_coordination_mode' => 'proxy']);

	// Lists.
	$lists = new ListsPage($shield);
	$view = $lists->values();
	shieldCheck(count($view['feeds']) === 4 && $view['level'] === 'normal' && count($view['catalogue']) === 12, 'lists view');
	$own = static fn(string $url) => $edit($lists, 'feedSave', ['revision' => $lists->values()['revision'], 'name' => 'Own', 'url' => $url, 'kind' => 'block']);
	$own('https://own.example/list.txt');
	shieldRefuse(static fn() => $own('https://own.example/list.txt'), InvalidField::class, 'duplicate list');
	shieldRefuse(static fn() => $own('http://own.example/plain.txt'), InvalidField::class, 'plain http list');
	shieldRefuse(static fn() => $edit($lists, 'feedPreset', ['revision' => $lists->values()['revision'], 'preset' => 'adguard_dns']), InvalidField::class, 'preset already present');
	$edit($lists, 'feedPreset', ['revision' => $lists->values()['revision'], 'preset' => 'oisd_small']);
	$id = FeedCatalog::identifier('https://own.example/list.txt');
	$edit($lists, 'feedToggle', ['revision' => $lists->values()['revision'], 'id' => $id]);
	$row = array_values(array_filter($lists->values()['feeds'], static fn(array $f): bool => $f['id'] === $id))[0];
	shieldCheck(!$row['enabled'] && $row['state'] === 'off', 'list turned off');
	$edit($lists, 'level', ['revision' => $lists->values()['revision'], 'level' => 'light']);
	shieldCheck($lists->values()['level'] === 'light' && count(array_filter($lists->values()['feeds'], static fn(array $f): bool => $f['preset'] === 'hagezi_light' && $f['enabled'])) === 1, 'level applied');
	$edit($lists, 'options', ['revision' => $lists->values()['revision'], 'feed_update_interval' => 'weekly']);
	$edit($lists, 'feedDelete', ['revision' => $lists->values()['revision'], 'id' => $id]);
	shieldRefuse(static fn() => $edit($lists, 'feedDelete', ['revision' => $lists->values()['revision'], 'id' => $id]), InvalidField::class, 'delete twice');

	// Allowlist.
	$allow = new AllowlistPage($shield);
	$edit($allow, 'entrySave', ['revision' => $allow->values()['revision'], 'domain' => "One.example\nhttps://two.example/x\none.example", 'subdomains' => true, 'comment' => 'partners']);
	shieldCheck(array_column($allow->values()['entries'], 'domain') === ['one.example', 'two.example'], 'domains added once');
	shieldRefuse(static fn() => $edit($allow, 'entrySave', ['revision' => $allow->values()['revision'], 'domain' => 'bad name', 'subdomains' => true]), InvalidField::class, 'bad domain');
	$edit($allow, 'entrySave', ['revision' => $allow->values()['revision'], 'index' => 1, 'domain' => 'three.example', 'subdomains' => false, 'comment' => '']);
	$edit($allow, 'entryToggle', ['revision' => $allow->values()['revision'], 'index' => 0]);
	$edit($allow, 'entryBulk', ['revision' => $allow->values()['revision'], 'indices' => [0, 1], 'action' => 'on']);
	shieldCheck($allow->values()['enabled'] === 2, 'bulk on');
	shieldRefuse(static fn() => $edit($allow, 'entryDelete', ['revision' => $allow->values()['revision'], 'index' => 9]), InvalidField::class, 'missing entry');
	$edit($allow, 'entryBulk', ['revision' => $allow->values()['revision'], 'indices' => [0], 'action' => 'delete']);
	shieldCheck(array_column($allow->values()['entries'], 'domain') === ['three.example'], 'bulk delete');

	// Rules and rewrites.
	$rules = new RulesPage($shield);
	$edit($rules, 'rulesSave', ['revision' => $rules->values()['revision'], 'custom_rules' => "||a.example^\r\n@@||b.example^\n! c\n127.0.0.1 d.example"]);
	shieldCheck($rules->values()['counts'] === ['block' => 1, 'allow' => 1, 'hosts' => 1, 'comment' => 1], 'rule counts');
	$edit($rules, 'rewriteSave', ['revision' => $rules->values()['revision'], 'domain' => '*.Home.lan', 'answer' => '192.168.1.10']);
	$edit($rules, 'rewriteSave', ['revision' => $rules->values()['revision'], 'domain' => 'nas.lan', 'answer' => 'storage.lan']);
	shieldCheck(array_column($rules->values()['rewrites'], 'type') === ['A', 'CNAME'], 'rewrite types');
	shieldRefuse(static fn() => $edit($rules, 'rewriteSave', ['revision' => $rules->values()['revision'], 'domain' => 'x y', 'answer' => '1.1.1.1']), InvalidField::class, 'bad rewrite domain');
	shieldRefuse(static fn() => $edit($rules, 'rewriteSave', ['revision' => $rules->values()['revision'], 'domain' => 'nas.lan', 'answer' => 'storage.lan']), InvalidField::class, 'duplicate rewrite');
	$edit($rules, 'rewriteToggle', ['revision' => $rules->values()['revision'], 'index' => 0]);
	$edit($rules, 'rewriteDelete', ['revision' => $rules->values()['revision'], 'index' => 1]);
	shieldCheck(count($rules->values()['rewrites']) === 1 && !$rules->values()['rewrites'][0]['enabled'], 'rewrite toggle and delete');

	// Clients.
	$clients = new ClientsPage($shield);
	$profile = ['revision' => $clients->values()['revision'], 'name' => 'Kids', 'ids' => ['192.168.1.50', 'tablet.lan'], 'filtering' => 'on', 'blocked_services' => ['discord', 'discord'],
		'schedule_enable' => true, 'schedule_tz' => 'Local', 'schedule_days' => ['mon|16:00|20:00']];
	$edit($clients, 'profileSave', $profile);
	shieldCheck($clients->values()['profiles'][0]['schedule_days'] === ['mon|16:00|20:00'] && $clients->values()['profiles'][0]['blocked_services'] === ['discord'], 'profile saved');
	foreach ([['ids' => ['bad id']], ['schedule_days' => ['mon|20:00|16:00']], ['schedule_days' => ['mon|x']], ['blocked_services' => ['nope']], ['name' => 'Kids']] as $bad) {
		shieldRefuse(static fn() => $edit($clients, 'profileSave', ['revision' => $clients->values()['revision']] + $bad + $profile), InvalidField::class, json_encode($bad));
	}
	$edit($clients, 'servicesSave', ['revision' => $clients->values()['revision'], 'blocked_services' => ['youtube'], 'services_schedule_enable' => false, 'services_schedule_tz' => 'Europe/Copenhagen', 'services_schedule_days' => []]);
	shieldCheck($clients->values()['blocked_services'] === ['youtube'] && count($clients->values()['services']) === 139, 'network-wide services');
	$edit($clients, 'profileDelete', ['revision' => $clients->values()['revision'], 'index' => 0]);
	shieldCheck($clients->values()['profiles'] === [], 'profile deleted');

	// Status: block and allow from the log.
	$status = new StatusPage($shield);
	$edit($status, 'blockDomain', ['revision' => $status->values()['revision'], 'domain' => 'Tracker.example']);
	shieldCheck(str_contains($rules->values()['custom_rules'], '||tracker.example^'), 'block from the log');
	$edit($status, 'allowDomain', ['revision' => $status->values()['revision'], 'domain' => 'ok.example']);
	shieldCheck(in_array('ok.example', $status->values()['allowed'], true), 'allow from the log');
	shieldCheck($status->queryValues(['status' => 'blocked'])['log'] === ['rows' => [], 'more' => false], 'no log while the filter is not running');
	shieldRefuse(static fn() => $edit($status, 'allowDomain', ['revision' => $status->values()['revision'], 'domain' => '']), InvalidField::class, 'empty domain');

	// The saved file is JSON in the pinned location and loads again.
	$reloaded = ShieldConfig::fromDocument($store->document());
	shieldCheck($reloaded->get('dns_coordination_mode') === 'proxy' && $reloaded->get('feed_update_interval') === 'weekly', 'reload');

	// List downloads: fake transport, own directory; a failed download keeps the previous copy.
	$files = $dir . '/lists';
	mkdir($files, 0700);
	$answers = ['https://ok.example/a.txt' => "! header\n||ads.example^\n||track.example^\n", 'https://page.example/b.txt' => '<html>nope</html>', 'https://empty.example/c.txt' => "! only comments\n"];
	$fetch = static function (string $url) use (&$answers): string { return $answers[$url] ?? throw new RuntimeException('The download failed (HTTP 404).'); };
	$updater = new FeedUpdater($files, $dir . '/status.json', $fetch, static fn(): int => 1000);
	$feed = static fn(string $id, string $url, bool $on = true): array => ['id' => $id, 'name' => $id, 'url' => $url, 'enabled' => $on, 'category' => 'Custom', 'kind' => 'block', 'preset' => ''];
	$set = [$feed('aaaaaaaa', 'https://ok.example/a.txt'), $feed('bbbbbbbb', 'https://page.example/b.txt'), $feed('cccccccc', 'https://empty.example/c.txt'),
		$feed('dddddddd', 'https://gone.example/d.txt'), $feed('eeeeeeee', 'https://off.example/e.txt', false)];
	$result = $updater->update($set);
	shieldCheck($result['aaaaaaaa'] === ['ok' => true, 'time' => 1000, 'rules' => 2, 'error' => ''], 'good list');
	shieldCheck(!$result['bbbbbbbb']['ok'] && !$result['cccccccc']['ok'] && !$result['dddddddd']['ok'] && !isset($result['eeeeeeee']), 'bad lists and disabled list');
	shieldCheck(file_get_contents(AdGuardYaml::feedFile($files, 'https://ok.example/a.txt')) === "! header\n||ads.example^\n||track.example^\n", 'list file written');
	$answers['https://ok.example/a.txt'] = '';
	$again = $updater->update($set);
	shieldCheck(!$again['aaaaaaaa']['ok'] && $again['aaaaaaaa']['rules'] === 2 && $again['aaaaaaaa']['time'] === 1000
		&& str_contains((string)file_get_contents(AdGuardYaml::feedFile($files, 'https://ok.example/a.txt')), '||ads.example^'), 'a failed download keeps the old copy');
	$updater->placeholders([$feed('ffffffff', 'https://new.example/f.txt')]);
	shieldCheck(is_file(AdGuardYaml::feedFile($files, 'https://new.example/f.txt')), 'placeholder');
	$updater->prune([$feed('aaaaaaaa', 'https://ok.example/a.txt')]);
	shieldCheck(count(glob($files . '/feed_*.txt')) === 1 && $updater->lastUpdate() === 1000, 'prune');
	shieldCheck(ListsPage::state($set[0], ['ok' => true, 'time' => 1000, 'rules' => 5, 'error' => ''], 1000 + 4 * 24 * 3600, 24) === 'stale'
		&& ListsPage::state($set[0], null, 1, 24) === 'pending' && ListsPage::state($set[4], null, 1, 24) === 'off', 'list states');
} finally {
	exec('rm -rf ' . escapeshellarg($dir));
}

// The AdGuard Home API reductions.
$api = new ShieldApi(3000, static fn(string $method, string $url, ?string $body): string => json_encode(['num_dns_queries' => 200, 'num_blocked_filtering' => 50,
	'avg_processing_time' => 0.0123, 'top_queried_domains' => [['a.example' => 9], ['b.example' => 4]], 'top_blocked_domains' => [], 'top_clients' => [['192.168.1.5' => 7]],
	'data' => [['time' => '2030-01-01T00:00:00Z', 'question' => ['name' => 'ads.example', 'type' => 'A'], 'client' => '192.168.1.5', 'reason' => 'FilteredBlackList'],
		['time' => 't', 'question' => ['name' => 'ok.example', 'type' => 'A'], 'client' => 'c', 'reason' => 'NotFilteredNotFound', 'upstream' => 'tls://1.1.1.1', 'elapsedMs' => '12.34'],
		['time' => 't', 'question' => ['name' => 'r.example', 'type' => 'A'], 'client' => 'c', 'reason' => 'Rewrite']]]));
$summary = ShieldApi::summary($api->stats());
shieldCheck($summary['queries'] === 200 && $summary['percent'] === 25.0 && $summary['averageMs'] === 12.3 && $summary['topQueried'][0] === ['name' => 'a.example', 'count' => 9], 'stats summary');
$rows = ShieldApi::rows($api->queryLog(50, 0, '', 'all'));
shieldCheck(array_column($rows, 'status') === ['blocked', 'allowed', 'rewritten'] && $rows[1]['elapsedMs'] === 12.3, 'log rows');

echo "Validated Threat Shield configuration, pages, YAML, lists and API reductions.\n";
