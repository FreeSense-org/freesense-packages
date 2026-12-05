<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\NodeSnmpTemplate;
use FreeSense\Packages\Fleet\{ControllerVault, SettingsTemplatePage, SettingsTemplates, SettingsTemplateSync, TemplateDomain};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name, $prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name, strlen($prefix)).'.php';
});
function ssCheck(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function ssRefused(callable $run): void {
	try { $run(); } catch (DomainException|InvalidField) { return; }
	throw new RuntimeException('An invalid operation was admitted.');
}
$dir = sys_get_temp_dir().'/fs-snmp-template-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$config = $dir.'/config'; $vault = new ControllerVault($config);
	$id = 'node-'.bin2hex(random_bytes(8));
	$vault->transaction(static function (array &$db) use ($id): void {
		$db['identity'] = ['prefix' => 'fd00112233445566'];
		$db['nodes'][$id] = ['host' => 16, 'node' => $id, 'role' => 'managed', 'label' => 'branch', 'hostname' => 'branch',
			'fingerprint' => bin2hex(random_bytes(32)), 'callback' => 'REDACT_ME_TEST'];
	});

	// SNMP: the community is write-only.
	$snmp = new SettingsTemplates($vault, TemplateDomain::Snmp);
	$base = ['name' => 'Branch SNMP', 'targets' => ['all'], 'enable' => true, 'syslocation' => 'Aarhus', 'syscontact' => 'noc', 'rocommunity' => 'Community-01'];
	ssRefused(fn() => $snmp->save(['rocommunity' => 'public'] + $base + ['revision' => $snmp->view()['revision']]));
	ssRefused(fn() => $snmp->save(['rocommunity' => ''] + $base + ['revision' => $snmp->view()['revision']]));
	$snmp->save($base + ['revision' => $snmp->view()['revision']]);
	$view = $snmp->view();
	$tid = $view['templates'][0]['id'];
	ssCheck(!array_key_exists('rocommunity', $view['templates'][0]) && $view['templates'][0]['hasrocommunity'] === true
		&& !str_contains(json_encode($view), 'Community-01'), 'The SNMP community was shown again.');
	$snmp->save(['template' => $tid, 'rocommunity' => '', 'syslocation' => 'Odense'] + $base + ['revision' => $view['revision']]);
	ssCheck($vault->inspect(fn(array $db): string => $db['snmpTemplates'][$tid]['rocommunity']) === 'Community-01', 'An empty community replaced the stored one.');

	$state = ['revision' => bin2hex(random_bytes(32)), 'owner' => null, 'conflict' => false, 'enable' => false, 'syslocation' => '', 'syscontact' => '', 'communityproof' => ''];
	$posted = [];
	$exchange = static function (string $method, ?array $body) use (&$state, &$posted): array {
		if ($method === 'POST') {
			$posted[] = $body;
			ssCheck($body['revision'] === $state['revision'], 'SNMP commit used the wrong snapshot.');
			$state = array_replace($state, ['owner' => $body['template'], 'enable' => $body['enable'], 'syslocation' => $body['syslocation'],
				'syscontact' => $body['syscontact'], 'communityproof' => NodeSnmpTemplate::proof($body['rocommunity'])]);
		}
		return [200, (object)['data' => (object)['values' => (object)$state]]];
	};
	$sync = new SettingsTemplateSync($vault, $config, $exchange, TemplateDomain::Snmp);
	$req = static fn() => ['revision' => $snmp->view()['revision'], 'template' => $tid, 'node' => $id];
	ssCheck($sync->run('preview', $req())['result'] === 'Different', 'SNMP preview did not report a difference.');
	ssCheck(!str_contains(json_encode($snmp->view()), 'Community-01'), 'The preview leaked the community.');
	$token = $snmp->view()['nodes'][0]['preview']['token'];
	ssCheck($sync->run('apply', $req() + ['token' => $token])['result'] === 'Applied' && $posted[0]['rocommunity'] === 'Community-01', 'SNMP apply was not verified.');
	ssCheck($sync->audit($id) === 'In sync', 'SNMP did not read back in sync.');
	// A changed community alone is drift.
	$state['communityproof'] = NodeSnmpTemplate::proof('Other-Community');
	ssCheck($sync->audit($id) === 'Different', 'A different community was not noticed.');
	$state['communityproof'] = NodeSnmpTemplate::proof('Community-01');

	// Remote logging.
	$syslog = new SettingsTemplates($vault, TemplateDomain::Syslog);
	$log = ['name' => 'Central logs', 'targets' => ['all'], 'enable' => true, 'servers' => ['192.0.2.9:514'], 'ipproto' => 'ipv4', 'contents' => ['filter', 'vpn']];
	ssRefused(fn() => $syslog->save(['servers' => []] + $log + ['revision' => $syslog->view()['revision']]));
	ssRefused(fn() => $syslog->save(['contents' => ['bogus']] + $log + ['revision' => $syslog->view()['revision']]));
	ssRefused(fn() => $syslog->save(['servers' => ['a.test', 'b.test', 'c.test', 'd.test']] + $log + ['revision' => $syslog->view()['revision']]));
	$syslog->save($log + ['revision' => $syslog->view()['revision']]);
	$lid = $syslog->view()['templates'][0]['id'];
	$lstate = ['revision' => bin2hex(random_bytes(32)), 'owner' => null, 'conflict' => false, 'enable' => false, 'servers' => [], 'ipproto' => 'ipv4', 'contents' => ['filter']];
	$lexchange = static function (string $method, ?array $body) use (&$lstate): array {
		if ($method === 'POST') $lstate = array_replace($lstate, ['owner' => $body['template'], 'enable' => $body['enable'], 'servers' => $body['servers'],
			'ipproto' => $body['ipproto'], 'contents' => $body['contents']]);
		return [200, (object)['data' => (object)['values' => (object)$lstate]]];
	};
	$lsync = new SettingsTemplateSync($vault, $config, $lexchange, TemplateDomain::Syslog);
	$lreq = static fn() => ['revision' => $syslog->view()['revision'], 'template' => $lid, 'node' => $id];
	ssCheck($lsync->run('preview', $lreq())['result'] === 'Different', 'Logging preview did not report a difference.');
	$ltoken = $syslog->view()['nodes'][0]['preview']['token'];
	ssCheck($lsync->run('apply', $lreq() + ['token' => $ltoken])['result'] === 'Applied' && $lsync->audit($id) === 'In sync', 'Logging ownership was not verified.');
	ssRefused(fn() => $syslog->delete($lid, $syslog->view()['revision']));

	// The page routes each operation to its own domain.
	putenv('FREESENSE_CONFIG_DIR='.$config);
	$page = new SettingsTemplatePage();
	foreach (['snmp', 'syslog'] as $kind) ssCheck($page->queryValues(['kind' => $kind])['templates'] !== [] && isset($page->values()[$kind]), "The $kind templates are not listed.");
	ssCheck($page->queryValues(['kind' => 'syslog', 'q' => '192.0.2.9'])['templates'] !== [], 'Search by log server failed.');
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
echo "Fleet SNMP and remote logging templates: write-only community, validation, preview, apply, drift and page routing passed.\n";
