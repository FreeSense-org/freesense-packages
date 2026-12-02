<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\{ControllerGroups, ControllerVault, TemplateDomain, SettingsTemplates, SettingsTemplateSync};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name, $prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name, strlen($prefix)).'.php';
});
function dnsCheck(bool $ok, string $reason): void {
	if (!$ok) throw new RuntimeException($reason);
}
function refusedDns(callable $run): void {
	try { $run(); } catch (DomainException|InvalidField) { return; }
	throw new RuntimeException('An invalid DNS operation was admitted.');
}
$dir = sys_get_temp_dir().'/fs-dns-template-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$config = $dir.'/config'; $vault = new ControllerVault($config); $templates = new SettingsTemplates($vault);
	$id = 'node-'.bin2hex(random_bytes(8)); $monitor = 'node-'.bin2hex(random_bytes(8));
	$vault->transaction(static function (array &$db) use ($id, $monitor): void {
		$db['identity'] = ['prefix' => 'fd00112233445566'];
		foreach ([$id, $monitor] as $idx => $node) {
			$db['nodes'][$node] = ['host' => $idx+16, 'node' => $node, 'role' => $idx===0?'managed':'monitor', 'label' => $node,
				'hostname' => 'branch', 'fingerprint' => bin2hex(random_bytes(32)), 'callback' => 'REDACT_ME_TEST'];
		}
	});
	$groups = new ControllerGroups($vault);
	$groups->change('save', ['revision' => $groups->view()['revision'], 'name' => 'Canary', 'color' => '1', 'members' => [$id, $monitor]]);
	$group = $groups->view()['groups'][0]['id'];
	$desired = ['name' => 'Retail DNS', 'targets' => ['g:'.$group], 'dnsservers' => ['192.0.2.1','2001:db8::1'], 'dnsallowoverride' => false];
	$save = static fn(array $f) => $templates->save($f + ['revision' => $templates->view()['revision']]);
	$save($desired);
	$tid = $templates->view()['templates'][0]['id'];
	$base = static fn() => ['revision' => $templates->view()['revision'], 'template' => $tid, 'node' => $id];
	$node = static fn() => $templates->view()['nodes'][0];
	refusedDns(fn() => $save(['name' => 'Overlapping', 'targets' => ['all']] + $desired));
	refusedDns(fn() => $groups->change('delete', ['revision' => $groups->view()['revision'], 'id' => $group]));
	refusedDns(fn() => $save(['dnsservers' => ['2001:db8::1','2001:db8:0::1'], 'template' => $tid] + $desired));
	$time = new SettingsTemplates($vault,TemplateDomain::Time);
	$time->save(['revision'=>$time->view()['revision'],'name'=>'Office clocks','targets'=>['g:'.$group],'timezone'=>'Europe/Copenhagen','timeservers'=>['ntp.example.test']]);
	$clock = $time->view();
	$timeBase = ['revision'=>$clock['revision'],'node'=>$id,'template'=>$clock['templates'][0]['id']];
	$timeState = ['revision'=>bin2hex(random_bytes(32)),'owner'=>null,'conflict'=>false,'timezone'=>'Etc/UTC','timeservers'=>['pool.ntp.org']];
	$timeExchange = static function(string $method,?array $body) use (&$timeState): array {
		if ($method==='POST') {
			dnsCheck(!isset($body['dnsservers']) && $body['revision']===$timeState['revision'],'Time commit used the wrong settings snapshot.');
			$timeState=array_replace($timeState,['owner'=>$body['template'],'timeservers'=>$body['timeservers'],'timezone'=>$body['timezone']]);
		}
		return [200,(object)['data'=>(object)['values'=>(object)$timeState]]];
	};
	$timeSync = new SettingsTemplateSync($vault,$config,$timeExchange,TemplateDomain::Time);
	dnsCheck($timeSync->run('preview',$timeBase)['result']==='Different' && $node()['preview']===null,'Time preview leaked into DNS.');
	$timeToken=$time->view()['nodes'][0]['preview']['token'];
	dnsCheck($timeSync->run('apply',$timeBase+['token'=>$timeToken])['result']==='Applied' && $timeSync->audit($id)==='In sync','Time ownership was not verified.');
	refusedDns(fn() => $time->delete($timeBase['template'],$timeBase['revision']));
	$actual = ['revision' => bin2hex(random_bytes(32)), 'owner' => null, 'conflict' => false, 'dnsallowoverride' => true, 'dnsservers' => []];
	$calls = []; $lose = false; $refuse = false;
	$exchange = static function (string $method, ?array $body) use (&$calls, &$actual, &$lose, &$refuse): array {
		$calls[] = $method;
		if ($method === 'POST') {
			if ($refuse || !hash_equals($actual['revision'], $body['revision'])) return [409, (object)[]];
			dnsCheck((bool)preg_match('/\A[a-f0-9]{32}\z/', $body['operation']), 'No unique operation ID.');
			$actual = ['revision' => bin2hex(random_bytes(32)), 'owner' => $body['template'], 'conflict' => false,
				'dnsallowoverride' => $body['dnsallowoverride'], 'dnsservers' => $body['dnsservers']];
			if ($lose) throw new RuntimeException('synthetic lost response');
		}
		return [200, (object)['data' => (object)['values' => (object)$actual]]];
	};
	$sync = new SettingsTemplateSync($vault, $config, $exchange);
	refusedDns(fn() => $sync->run('apply', ['token' => str_repeat('0',32)] + $base()));
	refusedDns(fn() => $sync->run('preview', ['node' => $monitor] + $base()));
	dnsCheck($calls === [], 'Monitor access or a write without preview reached transport.');
	dnsCheck($sync->run('preview', $base())['result'] === 'Different', 'Wrong drift classification.');
	$old = $node()['preview']['token'];
	$save(['template' => $tid, 'dnsservers' => array_reverse($desired['dnsservers'])] + $desired);
	refusedDns(fn() => $sync->run('apply', ['token' => $old] + $base()));
	dnsCheck($node()['preview'] === null, 'Editing a template kept the old preview actionable.');
	$sync->run('preview', $base());
	$apply = ['token' => $node()['preview']['token']] + $base();
	$lose = true;
	dnsCheck($sync->run('apply', $apply)['result'] === 'Delivery unconfirmed' && $node()['preview'] === null, 'Ambiguous write was reported as verified.');
	refusedDns(fn() => $sync->run('apply', $apply));
	dnsCheck($sync->run('preview', $base())['result'] === 'In sync' && count(array_keys($calls, 'POST', true))===1, 'Lost response caused another write.');
	$actual['conflict'] = true;
	dnsCheck($sync->run('preview', $base())['result'] === 'Ownership conflict', 'Local edit was silently accepted.');
	refusedDns(fn() => $sync->run('apply', ['token' => $node()['preview']['token']] + $base()));
	$lose = false; $actual['conflict'] = false; $actual['owner'] = null;
	dnsCheck($sync->run('preview', $base())['result'] === 'Unclaimed', 'Unclaimed template was treated as applied.');
	$refuse = true;
	dnsCheck($sync->run('apply', ['token' => $node()['preview']['token']] + $base())['result'] === 'Refused', 'Remote refusal lost.');
	$refuse = false; $sync->run('preview', $base());
	dnsCheck($sync->run('apply', ['token' => $node()['preview']['token']] + $base())['result'] === 'Applied', 'Verified DNS change not recorded.');
	dnsCheck(!str_contains(json_encode($templates->view()), 'REDACT_ME_TEST'), 'Remote credential leaked.');
	refusedDns(fn() => $templates->delete($tid, $templates->view()['revision']));
	$save(['template' => $tid, 'targets' => []] + $desired);
	dnsCheck($sync->run('preview', $base())['result'] === 'Release required', 'An untargeted claim disappeared.');
	$actual['owner'] = null;
	dnsCheck($sync->run('preview', $base())['result'] === 'Released', 'A locally released owner still blocked retirement.');
	$templates->delete($tid, $templates->view()['revision']);
	dnsCheck($templates->view()['templates'] === [], 'Released template did not retire.');
	$history = $vault->inspect(static fn(array $db): array => FreeSense\Packages\Fleet\ActivityLog::listing($db, ['state' => 'attention']));
	dnsCheck(in_array('Delivery unconfirmed', array_column($history, 'result'), true) && !str_contains(json_encode($history), 'REDACT_ME_TEST'), 'Missing or unsafe DNS activity.');
	echo "Managed DNS targets, order, conflict, stale review, ambiguous delivery, refusal and success passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
