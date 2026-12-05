<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Packages\WebGateway\{Context, DiagnosticsPage, Editor, Feeds, FeedsPage, Gateway, Hook, ListenersPage, PoliciesPage, ProxyProcess, Renderer, Rules, Service, Simulator, Spec,
	StatusPage, Store};
use FreeSense\Packages\WebGatewayAv\Companion;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$root = dirname(__DIR__) . '/www/';
spl_autoload_register(static function (string $name) use ($root): void {
	foreach (['FreeSense\\Packages\\WebGateway\\' => 'FreeSense-pkg-WebGateway/files/usr/local/FreeSense/lib/Packages/WebGateway/',
		'FreeSense\\Packages\\WebGatewayAv\\' => 'FreeSense-pkg-WebGateway-AV/files/usr/local/FreeSense/lib/Packages/WebGatewayAv/'] as $namespace => $directory) {
		if (str_starts_with($name, $namespace) && is_file($root . $directory . substr($name, strlen($namespace)) . '.php')) {
			require $root . $directory . substr($name, strlen($namespace)) . '.php';
		}
	}
});

function wgCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function wgRefuse(callable $run, string $type, string $reason): void {
	try { $run(); } catch (Throwable $error) {
		if ($error instanceof $type) return;
		throw $error;
	}
	throw new LogicException('Accepted: ' . $reason);
}

// Pure rules.
wgCheck(Rules::lines("# c\nb.example\n\nA.example\nb.example") === ['b.example', 'A.example'], 'lines drop comments and repeats');
wgCheck(Rules::domain('.Example.COM') === '.example.com' && Rules::domain('a..b') === null && Rules::domain('bad name') === null && Rules::domain('-a.com') === null, 'domain');
wgCheck(Rules::normalizeDomains("A.com\n.b.com\na.com", 'f') === "a.com\n.b.com", 'domains normalised');
wgRefuse(static fn() => Rules::normalizeDomains('a b', 'blocked_domains'), InvalidField::class, 'domain with a space');
wgCheck(Rules::normalizeNetworks("10.0.0.0/8\nfd00::/8", 'f') === "10.0.0.0/8\nfd00::/8", 'networks');
wgRefuse(static fn() => Rules::normalizeNetworks('10.0.0.0/33', 'exempt_sources'), InvalidField::class, 'prefix too long');
wgCheck(Rules::validSchedule('night|MTWHFAS|22:00-06:00') && !Rules::validSchedule('night|MTWHFAS|25:00-06:00') && !Rules::validSchedule('a b|M|10:00-11:00'), 'schedules');
wgCheck(Rules::validIcapUrl('icap://scan.example:1344/reqmod') && !Rules::validIcapUrl('http://x/y') && !Rules::validIcapUrl('icap://u:p@h/x') && !Rules::validIcapUrl('icap://h/x?a=1'), 'icap urls');
wgCheck(Rules::validFeedUrl('https://feeds.example/list.txt') && !Rules::validFeedUrl('http://feeds.example/a') && !Rules::validFeedUrl('https://u:p@feeds.example/a'), 'feed urls');
wgCheck(Rules::protectedDirective("http_port 1\n") && Rules::protectedDirective("x\n  include /etc/passwd") && !Rules::protectedDirective('request_body_max_size 1 MB'), 'protected directives');
wgCheck(Rules::host('proxy.example') && Rules::host('192.0.2.1') && !Rules::host('a b') && !Rules::host(''), 'hosts');
wgCheck(Rules::network('192.168.1.77', 24) === '192.168.1.0/24' && Rules::network('2001:db8::1', 32) === '2001:db8::/32' && Rules::network('1.2.3.4', 40) === null, 'network math');
wgCheck(Rules::matches('a.example.com', '.example.com') && Rules::matches('example.com', '.example.com') && !Rules::matches('badexample.com', '.example.com') && Rules::matches('a.com', 'a.com') && !Rules::matches('b.a.com', 'a.com'), 'matches');

// The settings table: every field has a page of the table, a default, and a control in the manifest of that page.
$manifests = [];
foreach (glob($root . 'FreeSense-pkg-WebGateway/files/usr/local/share/FreeSense/web-packages/*.json') as $file) {
	$manifests[basename($file, '.json')] = json_decode((string)file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
}
wgCheck(count($manifests) === 9, 'nine manifests');
$ids = ['listeners' => 'webgateway', 'tls' => 'webgateway-tls', 'policies' => 'webgateway-policies', 'identity' => 'webgateway-identity', 'threat' => 'webgateway-threat',
	'feeds' => 'webgateway-feeds', 'cache' => 'webgateway-cache'];
foreach ($ids as $page => $id) {
	$fields = array_keys($manifests[$id]['operations']['save']['fields']);
	$expected = ['revision', ...array_keys(Spec::pageFields($page))];
	if ($page === 'cache') $expected[] = 'upstream_password_clear';
	sort($fields);
	sort($expected);
	wgCheck($fields === $expected, "manifest $id fields match the table: " . json_encode(array_merge(array_diff($fields, $expected), array_diff($expected, $fields))));
	wgCheck($manifests[$id]['tab']['group'] === 'webgateway', "$id is a tab of the Web Gateway");
}
foreach (Spec::fields() as $name => $field) {
	wgCheck(array_key_exists('default', $field) && ($field['page'] === null || in_array($field['page'], Spec::PAGES, true)), "field $name");
}
$hookDeclared = array_keys($manifests['webgateway']['pfHook']['redirects']);
wgCheck($hookDeclared === ['http4', 'http6', 'https4', 'https6'] && $manifests['webgateway']['pfHook']['redirects']['https6']['toPort'] === Spec::HTTPS_INTERCEPT, 'hook declaration');

// Store: the 1.2 layout, every element written, unknown elements kept, other schema ignored.
$doc = new DOMDocument();
$doc->loadXML('<freesense><installedpackages/></freesense>');
wgCheck(Store::read($doc) === Spec::defaults(), 'defaults without a section');
$settings = Spec::defaults();
$settings['enable'] = 'on';
$settings['interfaces'] = ['lan', 'opt1'];
$settings['blocked_domains'] = "a.example\n.b.example";
Store::write($doc, $settings);
$section = (new DOMXPath($doc))->query('/freesense/installedpackages/webgateway')->item(0);
$names = array_map(static fn(DOMElement $e): string => $e->tagName, iterator_to_array($section->childNodes));
wgCheck($names === ['schema', ...array_keys(Spec::fields())], 'every element is written in order');
wgCheck((new DOMXPath($doc))->evaluate('string(/freesense/installedpackages/webgateway/interfaces)') === 'lan,opt1'
	&& (new DOMXPath($doc))->evaluate('string(/freesense/installedpackages/webgateway/blocked_domains)') === base64_encode("a.example\n.b.example")
	&& (new DOMXPath($doc))->evaluate('string(/freesense/installedpackages/webgateway/enable)') === 'on', 'lists are CSV, text areas base64');
wgCheck(Store::read($doc) === $settings, 'round trip');
$section->appendChild($doc->createElement('extra_thing', 'keep'));
Store::write($doc, $settings);
wgCheck((new DOMXPath($doc))->evaluate('string(/freesense/installedpackages/webgateway/extra_thing)') === 'keep', 'unknown elements kept');
$other = new DOMDocument();
$other->loadXML('<freesense><installedpackages><webgateway><schema>1</schema><enable>on</enable></webgateway></installedpackages></freesense>');
wgCheck(Store::read($other)['enable'] === '', 'another schema reads as defaults');

// Editor.
$context = new Context(['lan' => ['label' => 'Office', 'addresses' => ['192.168.1.1', 'fd00::1'], 'networks' => ['192.168.1.0/24', 'fd00::/64']]], [], [], ['alice' => '$2y$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz0123']);
$base = Spec::defaults();
$ok = static fn(string $page, array $input, ?array $current = null) => Editor::apply($current ?? $base, $page, $input, $context);
$on = $ok('listeners', ['enable' => true, 'interfaces' => ['lan'], 'listener_modes' => ['explicit', 'intercept_http'], 'port' => '8080']);
wgCheck($on['enable'] === 'on' && $on['port'] === '8080' && $on['interfaces'] === ['lan'], 'listener save');
foreach ([['listeners', ['enable' => true]], ['listeners', ['port' => 3129]], ['listeners', ['interfaces' => ['opt9']]], ['listeners', ['listener_modes' => ['weird']]],
	['listeners', ['port' => 'abc']], ['listeners', ['exempt_sources' => 'nonsense']], ['tls', ['tls_mode' => 'full']],
	['tls', ['tls_mode' => 'full', 'tls_ack' => true]], ['identity', ['auth_mode' => 'ldap', 'auth_server' => 'x']], ['identity', ['auth_mode' => 'kerberos']],
	['identity', ['auth_realm' => 'a"b']], ['threat', ['icap_enable' => true]], ['threat', ['icap_req_url' => 'http://x/y']], ['threat', ['local_av_enable' => true]],
	['feeds', ['feeds_enable' => true]], ['feeds', ['feed_urls' => 'http://x.example/a']], ['policies', ['schedules' => 'broken']], ['cache', ['upstream_enable' => true]],
	['cache', ['custom_options' => 'http_port 3128']], ['policies', ['blocked_domains' => 'a b']], ['cache', ['cache_size_mb' => 1]], ['tls', ['tls_mode' => 'other']]] as [$page, $bad]) {
	wgRefuse(static fn() => $ok($page, $bad), InvalidField::class, $page . json_encode($bad));
}
wgRefuse(static fn() => $ok('listeners', ['unknown' => 1]), InvalidArgumentException::class, 'a field of another page');
wgCheck($ok('identity', ['auth_mode' => 'local'], $on)['auth_mode'] === 'local', 'authentication with an explicit listener');
$transparent = $ok('listeners', ['enable' => true, 'interfaces' => ['lan'], 'listener_modes' => ['intercept_http']]);
wgRefuse(static fn() => $ok('identity', ['auth_mode' => 'local'], $transparent), InvalidField::class, 'authentication with only a transparent listener');
wgRefuse(static fn() => $ok('listeners', ['listener_modes' => ['intercept_https']], $transparent), InvalidField::class, 'transparent https without inspection');
$password = $ok('cache', ['upstream_enable' => true, 'upstream_host' => 'parent.example', 'upstream_user' => 'u', 'upstream_password' => 'secret']);
wgCheck($password['upstream_password'] === 'secret' && $ok('cache', ['upstream_password' => ''], $password)['upstream_password'] === 'secret'
	&& $ok('cache', ['upstream_password_clear' => true], $password)['upstream_password'] === '', 'password kept unless cleared');

// Renderer.
$explicit = $ok('listeners', ['enable' => true, 'interfaces' => ['lan'], 'listener_modes' => ['explicit'], 'port' => '3128']);
$conf = (new Renderer($explicit, $context))->config('/d');
foreach (['http_port 192.168.1.1:3128 name=wg_explicit_0', 'http_port [fd00::1]:3128 name=wg_explicit_1', 'acl local_clients src "/d/clients.acl"', 'http_access deny !local_clients',
	'http_access allow local_clients', 'cache deny all', 'forwarded_for delete', 'access_log daemon:/var/log/squid/access.log freesense', 'refresh_pattern . 0 20% 4320'] as $needle) {
	wgCheck(str_contains($conf, $needle), "squid.conf lacks $needle");
}
wgCheck(!str_contains($conf, 'intercept') && !str_contains($conf, 'ssl_bump') && !str_contains($conf, 'icap_enable'), 'nothing unrequested is rendered');
$files = (new Renderer($explicit, $context))->files('/d');
wgCheck(trim($files['clients.acl']) === "192.168.1.0/24\nfd00::/64" && isset($files['freesense.conf']) && !isset($files['local-users']), 'client files');
wgCheck(str_contains($files['exempt-destinations.acl'], '10.0.0.0/8') && str_contains($files['exempt-destinations.acl'], '192.168.1.0/24'), 'private space is always exempt');
$complex = $explicit;
$complex['listener_modes'] = ['explicit', 'intercept_http', 'intercept_https'];
$complex += [];
$complex = Editor::apply($complex, 'tls', ['tls_mode' => 'selective', 'tls_ack' => true, 'caref' => 'abc'], new Context($context->roles, ['abc' => ['descr' => 'CA', 'crt' => "CERT\n", 'prv' => "KEY\n"]]));
$ctx2 = new Context($context->roles, ['abc' => ['descr' => 'CA', 'crt' => "CERT\n", 'prv' => "KEY\n"]], [], ['alice' => 'hash1'], true);
$complex = Editor::apply($complex, 'identity', ['auth_mode' => 'local'], $ctx2);
$complex = Editor::apply($complex, 'policies', ['blocked_domains' => '.bad.example', 'schedules' => 'night|MTWHFAS|22:00-06:00', 'max_upload_mb' => '5', 'policy_mode' => 'standard'], $ctx2);
$complex = Editor::apply($complex, 'threat', ['icap_enable' => true, 'icap_req_url' => 'icap://scan.example:1344/reqmod', 'local_av_enable' => true], $ctx2);
$complex = Editor::apply($complex, 'cache', ['cache_profile' => 'downloads', 'bandwidth_profile' => 'balanced', 'upstream_enable' => true, 'upstream_host' => 'p.example',
	'upstream_never_direct' => true], $ctx2);
$render = new Renderer($complex, $ctx2, ['feed.example']);
$conf = $render->config('/d');
foreach (['http_port 127.0.0.1:3129 intercept name=wg_http4', 'https_port 127.0.0.1:3130 intercept ssl-bump cert=/d/inspection-ca.pem key=/d/inspection-ca.key',
	'acl wg_intercepted myportname wg_http4 wg_http6 wg_https4 wg_https6', 'http_access allow wg_intercepted wg_exempt_src', 'ssl_bump bump inspect_sites', 'ssl_bump splice all',
	'ssl_bump splice wg_intercepted wg_exempt_dst', 'auth_param basic program /usr/local/libexec/squid/basic_ncsa_auth "/d/local-users"', 'acl authenticated proxy_auth REQUIRED',
	'acl schedule_night time MTWHFAS 22:00-06:00', 'request_body_max_size 5 MB local_clients', 'cache_dir ufs /var/squid/cache 1024', 'delay_parameters 1 20971520/5242880',
	'cache_peer p.example parent 3128 0 no-query default', 'never_direct allow all', 'icap_service freesense_request reqmod_precache icap://127.0.0.1:1344/squidclamav bypass=0',
	'adaptation_access freesense_request deny wg_intercepted wg_exempt_dst', 'icap_send_client_ip on'] as $needle) {
	wgCheck(str_contains($conf, $needle), "complex squid.conf lacks $needle");
}
$files = $render->files('/d');
wgCheck($files['inspection-ca.pem'] === "CERT\n" && $files['inspection-ca.key'] === "KEY\n" && trim($files['local-users']) === 'alice:hash1'
	&& str_contains($files['block-domains.acl'], "feed.example") && str_contains($files['splice-domains.acl'], '.apple.com'), 'secret and list files');
wgCheck(Renderer::PRIVATE_FILES === array_values(array_intersect(Renderer::PRIVATE_FILES, Renderer::PRIVATE_FILES)) && in_array('inspection-ca.key', Renderer::PRIVATE_FILES, true), 'key file is private');
$pac = Renderer::pac($explicit, $context, '192.168.1.1:80');
wgCheck(str_contains($pac, 'return "PROXY 192.168.1.1:3128";') && str_contains($pac, 'isPlainHostName(host)'), 'pac');
wgCheck(str_contains(Renderer::pac($explicit, $context, 'bad host/'), 'PROXY 192.168.1.1:3128'), 'pac falls back to an interface address');

// Simulator.
$policy = $ok('policies', ['blocked_domains' => '.ads.example', 'allowed_domains' => 'ok.ads.example']);
$decision = Simulator::decide($policy, ['evil.example'], 'x.ads.example');
wgCheck($decision['action'] === 'block' && $decision['rule_kind'] === 'blocked', 'blocked destination');
wgCheck(Simulator::decide($policy, [], 'ok.ads.example')['action'] === 'allow' && Simulator::decide($policy, ['evil.example'], 'evil.example')['rule_kind'] === 'feed'
	&& Simulator::decide($policy, [], 'plain.example')['rule_kind'] === 'default', 'allow wins, feed, default');
wgCheck(Simulator::decide($ok('policies', ['policy_mode' => 'allowlist']), [], 'any.example')['action'] === 'block', 'allowlist mode');

// Feeds.
$dir = sys_get_temp_dir() . '/freesense-webgateway-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	wgCheck(Feeds::parse("# c\n0.0.0.0 Bad.example\n.worse.example # x\nnot valid\n") === ['bad.example', '.worse.example'], 'feed parsing');
	$feedSettings = $ok('feeds', ['feeds_enable' => true, 'feed_urls' => 'https://f.example/a.txt', 'feed_interval' => '6']);
	$bodies = ['https://f.example/a.txt' => "0.0.0.0 one.example\ntwo.example\n"];
	$feeds = new Feeds($dir . '/feeds', static function (string $url, int $max) use (&$bodies): ?string { return $bodies[$url] ?? null; });
	wgCheck($feeds->due($feedSettings, 1000000) && $feeds->domains() === [], 'a new feed is due');
	$status = $feeds->update($feedSettings, 1000000);
	wgCheck($status['entries'] === 2 && $feeds->domains() === ['one.example', 'two.example'] && !$feeds->due($feedSettings, 1000000 + 3600) && $feeds->due($feedSettings, 1000000 + 6 * 3600), 'feed compiled');
	$bodies = [];
	wgRefuse(static fn() => $feeds->update($feedSettings, 2000), PackageRefused::class, 'failed download');
	wgCheck($feeds->domains() === ['one.example', 'two.example'], 'last-known-good stays');
	$tiny = $feedSettings;
	$tiny['feed_max_entries'] = '1';
	$bodies = ['https://f.example/a.txt' => "a.example\nb.example\n"];
	wgRefuse(static fn() => $feeds->update($tiny, 3000), PackageRefused::class, 'too many entries');
	wgCheck($feeds->domains() === ['one.example', 'two.example'], 'still last-known-good');
	wgRefuse(static fn() => $feeds->update(Spec::defaults(), 1), PackageRefused::class, 'feeds off');

	// Hook plan: operator choice and proxy health.
	$plan = static fn(array $s, bool $running) => Hook::plan($s, $running, ['lan', 'opt1']);
	$both = Editor::apply($base, 'tls', ['tls_mode' => 'full', 'tls_ack' => true, 'caref' => 'abc'], $ctx2);
	$both = Editor::apply($both, 'listeners', ['enable' => true, 'interfaces' => ['lan'], 'listener_modes' => ['intercept_http', 'intercept_https'], 'failure_policy' => 'open'], $ctx2);
	wgCheck($plan($both, true) === ['enable' => true, 'redirects' => ['http4' => ['lan'], 'http6' => ['lan'], 'https4' => ['lan'], 'https6' => ['lan']]], 'plan with a running proxy');
	wgCheck($plan($both, false) === ['enable' => false, 'redirects' => []], 'fail open removes the redirects');
	$closed = $both;
	$closed['failure_policy'] = 'closed';
	wgCheck($plan($closed, false)['enable'] === true, 'fail closed keeps them');
	$closed['enable'] = '';
	wgCheck($plan($closed, true)['enable'] === false, 'off means no redirects');
	$explicitOnly = $explicit;
	wgCheck($plan($explicitOnly, true) === ['enable' => false, 'redirects' => []], 'explicit mode needs no redirect');
	$httpOnly = $both;
	$httpOnly['listener_modes'] = ['intercept_http'];
	wgCheck(array_keys($plan($httpOnly, true)['redirects']) === ['http4', 'http6'], 'http only');

	// Service with a recording process and command runner.
	$process = new class implements ProxyProcess {
		public bool $up = false; public array $log = [];
		public function running(): bool { return $this->up; }
		public function start(string $socket): void { $this->log[] = 'start ' . $socket; $this->up = true; }
		public function stop(): void { $this->log[] = 'stop'; $this->up = false; }
		public function reload(): void { $this->log[] = 'reload'; }
	};
	$parseCode = 0;
	$run = static function (array $argv) use (&$parseCode): array {
		if (in_array('-v', $argv, true)) return [0, "Squid Cache: Version 7.1\n"];
		if (in_array('parse', $argv, true)) return [$parseCode, $parseCode === 0 ? '' : 'FATAL: bad'];
		return [0, ''];
	};
	$service = new Service($dir . '/etc', $dir . '/state', $run, $process, null, new Feeds($dir . '/state/feeds', static fn() => null), true, 0);
	$invalid = $explicit;
	$invalid['custom_options'] = "inc\\\nlude example";
	wgRefuse(static fn() => $service->apply($invalid, $context), InvalidField::class, 'continued protected directive from storage');
	$invalid['custom_options'] = '';
	$invalid['memory_cache_mb'] = "128\ninvalid";
	wgRefuse(static fn() => $service->apply($invalid, $context), InvalidField::class, 'invalid stored numeric field');
	wgCheck($process->log === [] && !is_file($service->confFile()), 'invalid stored configuration has no service side effects');
	$started = $service->apply($explicit, $context);
	wgCheck($started['running'] && $process->log === ['start 192.168.1.1:3128'] && is_file($dir . '/etc/freesense.conf') && is_file($dir . '/etc/freesense.d/clients.acl'), 'service started and files installed');
	wgCheck(str_contains((string)file_get_contents($dir . '/etc/freesense.conf'), 'acl local_clients src "' . $dir . '/etc/freesense.d/clients.acl"'), 'installed config names the installed files');
	$parseCode = 1;
	wgCheck($service->test() === ['ok' => false, 'output' => ''], 'diagnostics do not disclose the parser input');
	$before = file_get_contents($dir . '/etc/freesense.conf');
	wgRefuse(static fn() => $service->apply($ok('listeners', ['port' => '9000'], $explicit), $context), PackageRefused::class, 'parse failure');
	wgCheck(file_get_contents($dir . '/etc/freesense.conf') === $before && $process->up, 'a refused configuration is not installed and the proxy keeps running');
	$parseCode = 0;
	$process->log = [];
	$service->apply($ok('listeners', ['port' => '9000'], $explicit), $context);
	wgCheck($process->log === ['reload'], 'a running proxy reloads: ' . json_encode($process->log));
	$active = file_get_contents($service->confFile());
	$failing = new Service($dir . '/etc', $dir . '/state', $run, $process, static function (): never {
		throw new RuntimeException('fixture activation failure');
	}, native: true, settle: 0);
	wgRefuse(static fn() => $failing->apply($complex, $ctx2), PackageRefused::class, 'activation after adding private optional files');
	wgCheck(file_get_contents($service->confFile()) === $active && !is_file($service->fragments() . '/local-users')
		&& !is_file($service->fragments() . '/inspection-ca.key') && end($process->log) === 'start 192.168.1.1:9000', 'rollback removes candidate secrets and uses the prior listener');
	$service->apply($complex, $ctx2);
	$savedKey = file_get_contents($service->fragments() . '/inspection-ca.key');
	wgRefuse(static fn() => $failing->apply($explicit, $context), PackageRefused::class, 'activation after removing private optional files');
	wgCheck(file_get_contents($service->fragments() . '/inspection-ca.key') === $savedKey, 'rollback restores removed secrets from the immediate predecessor');
	$service->prepare($explicit, $context);
	wgCheck(!is_file($service->fragments() . '/inspection-ca.key'), 'unconfirmed generation took effect');
	$service->restore();
	wgCheck(file_get_contents($service->fragments() . '/inspection-ca.key') === $savedKey && !is_file($dir . '/state/rollback.json'), 'interrupted activation recovered');
	$off = $explicit;
	$off['enable'] = '';
	$service->apply($off, $context);
	wgCheck(!$process->up && $service->status($off)['state'] === 'disabled', 'off stops the proxy');
	wgCheck($service->version() === '7.1', 'version');
	$wrong = new Service($dir . '/etc2', $dir . '/state2', static fn() => [0, "Squid Cache: Version 6.9\n"], $process, null, null, true, 0);
	wgRefuse(static fn() => $wrong->apply($explicit, $context), PackageRefused::class, 'other Squid version');
	$service->retire();
	wgCheck(!is_file($dir . '/etc/freesense.conf'), 'retire removes the config');

	// Pages against a temporary configuration.
	mkdir($dir . '/conf', 0700);
	$store = new ConfigurationStore($dir . '/conf');
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if><descr>Office</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<installedpackages><keep>yes</keep></installedpackages></freesense>');
	$bodies = ['https://f.example/a.txt' => "page.example\n"];
	$plain = new Service($dir . '/etc3', $dir . '/state3', $run, $process, null, new Feeds($dir . '/state3/feeds', static function (string $url) use (&$bodies): ?string { return $bodies[$url] ?? null; }), false);
	mkdir($dir . '/state3', 0700);
	$gateway = new Gateway($store, $plain, static fn(): bool => false);
	$edit = static fn(object $page, string $operation, array $fields): array => $store->editDocument(static fn(DOMDocument $doc): array => $page->execute($operation, $fields, $doc));
	$listeners = new ListenersPage($gateway);
	$first = $listeners->values();
	wgCheck($first['roleLabels'] === ['lan' => 'Office'] && $first['enabled'] === false && $first['status']['state'] === 'unavailable' && !array_key_exists('upstream_password', $first)
		&& $first['listeners'] === [] && $first['ports'] === ['explicit' => 3128, 'http' => 3129, 'https' => 3130], 'fresh state');
	$fieldsOf = static fn(array $values, string $page): array => array_intersect_key($values, Spec::pageFields($page));
	wgRefuse(static fn() => $edit($listeners, 'save', $fieldsOf($first, 'listeners') + ['revision' => str_repeat('0', 64)]), DomainException::class, 'stale revision');
	wgRefuse(static fn() => $edit($listeners, 'save', ['enable' => true, 'revision' => $first['revision']] + $fieldsOf($first, 'listeners')), InvalidField::class, 'enable without interface');
	wgCheck(!str_contains($store->read(), '<webgateway>'), 'a refused save wrote nothing');
	$edit($listeners, 'save', ['enable' => true, 'interfaces' => ['lan'], 'listener_modes' => ['explicit', 'intercept_http'], 'revision' => $first['revision']] + $fieldsOf($first, 'listeners'));
	$now = $listeners->values();
	wgCheck($now['enabled'] && $now['interfaces'] === ['lan'] && $now['revision'] !== $first['revision'] && count($now['listeners']) === 3, 'listeners saved: ' . json_encode($now['listeners']));
	wgCheck(str_contains($store->read(), '<keep>yes</keep>') && str_contains($store->read(), '<schema>2</schema>'), 'unrelated sections kept, schema written');
	$saved = [];
	$spy = static function (bool $enable, array $redirects) use (&$saved): ?string { $saved[] = [$enable, $redirects]; return null; };
	wgCheck(Hook::sync($store, $plain, $spy, $dir . '/state3') === null && $saved === [], 'fail open with a stopped proxy saves nothing');
	$view = $listeners->values();
	$edit($listeners, 'save', ['failure_policy' => 'closed', 'revision' => $view['revision']] + $fieldsOf($view, 'listeners'));
	wgCheck(Hook::sync($store, $plain, $spy, $dir . '/state3') === null && $saved === [[true, ['http4' => ['lan'], 'http6' => ['lan']]]], 'fail closed saves the redirects: ' . json_encode($saved));
	wgCheck(Hook::last($dir . '/state3')['enabled'] === true && Hook::last($dir . '/nowhere') === null, 'hook outcome recorded');
	$pac = $listeners->download('proxy.pac');
	wgCheck($pac !== null && $pac->size > 50 && $listeners->download('other') === null, 'pac download');
	wgRefuse(static fn() => $edit($listeners, 'restart', []) && $edit($listeners, 'unknown', []), InvalidArgumentException::class, 'unknown operation');
	$policies = new PoliciesPage($gateway);
	$view = $policies->values();
	$edit($policies, 'save', ['blocked_domains' => '.ads.example', 'revision' => $view['revision']] + $fieldsOf($view, 'policies'));
	$simulated = $policies->queryValues(['host' => 'x.ads.example']);
	wgCheck($simulated['simulation']['action'] === 'block' && !isset($policies->queryValues([])['simulation']), 'simulator through the page');
	$feedPage = new FeedsPage($gateway);
	$view = $feedPage->values();
	$edit($feedPage, 'save', ['feeds_enable' => true, 'feed_urls' => 'https://f.example/a.txt', 'revision' => $view['revision']] + $fieldsOf($view, 'feeds'));
	$edit($feedPage, 'update', []);
	wgCheck($feedPage->values()['compiled']['entries'] === 1 && $plain->feeds()->domains() === ['page.example'], 'feed update through the page');
	$status = (new StatusPage($gateway))->queryValues(['q' => 'x']);
	wgCheck($status['enabled'] && $status['log'] === [] && count($status['listeners']) === 3 && $status['feeds']['compiled']['entries'] === 1, 'status page');
	$log = $dir . '/access.log';
	file_put_contents($log, "a one\nb two\n\x01bad\nc one\n");
	wgCheck(StatusPage::tail($log, 'one') === ['a one', 'c one'] && StatusPage::tail($dir . '/none', '') === [], 'log tail');
	$diag = (new DiagnosticsPage($gateway))->values();
	wgCheck($diag['squid'] === '7.1' && $diag['antivirus'] === false && array_key_exists('hook', $diag), 'diagnostics');

	// The Local Antivirus companion renders its configuration and drives its services.
	wgCheck(str_contains(Companion::squidclamav(100), 'maxsize 104857600') && str_contains(Companion::cicap(), 'Port 127.0.0.1:1344')
		&& str_contains(Companion::cicap(), 'Service squidclamav squidclamav.so'), 'companion configuration');
	wgRefuse(static fn() => Companion::squidclamav(0), InvalidArgumentException::class, 'zero size');
	$calls = [];
	$companion = new Companion($dir . '/av', static function (array $argv) use (&$calls): int { $calls[] = implode(' ', array_slice($argv, 1)); return 0; });
	$companion->start(50);
	$companion->stop();
	wgCheck($calls === ['clamav_clamd onerestart', 'c_icap onerestart', 'c_icap onestop', 'clamav_clamd onestop'] && is_file($dir . '/av/squidclamav.conf')
		&& str_contains((string)file_get_contents($dir . '/av/squidclamav.conf'), 'maxsize 52428800'), 'companion services: ' . json_encode($calls));
} catch (Throwable $e) {
	throw $e;
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($dir);
}
echo "WebGateway ok\n";
