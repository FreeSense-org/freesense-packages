<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\{ActivityLog,ControllerAlerts,ControllerDashboard,ResourceHistory,ControllerPolling,ControllerVault,WallDisplay};
require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name,$prefix)) require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/'.substr($name,strlen($prefix)).'.php';
});
function check(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
$dir = rtrim(sys_get_temp_dir(),'/').'/fs-poll-'.bin2hex(random_bytes(6));
mkdir($dir,0700);
try {
	$store = $dir.'/system';
	$vault = new ControllerVault($store);
	$pin = bin2hex(random_bytes(32));
	$now = time();
	$vault->transaction(static function (array &$db) use ($pin): void {
		$db['identity']=['prefix'=>'fd11223344556677'];
		foreach (['first'=>16,'second'=>17] as $id=>$host) $db['nodes'][$id]=['label'=>$id,'host'=>$host,'callback'=>'synthetic','fingerprint'=>$pin];
	});
	$start = intdiv($now,1800)*1800-1800;
	$history = [];
	foreach ([[$start,2],[$start+60,0],[$start+30,9]] as [$at,$load]) {
		ResourceHistory::observe($history,['at'=>$at,'load'=>$load,'memory'=>null,'disk'=>0],$now);
	}
	ResourceHistory::observe($history,null,$now);
	$expected = [['time'=>$start+60,'load'=>0,'memory'=>null,'disk'=>0]];
	check(ResourceHistory::listing($history,$now)===$expected,'History lost a zero, fabricated a value or accepted an older sample.');
	$vault->transaction(static function (array &$db) use ($history): void { $db['nodes']['first'] += $history; });
	$dashboard = new ControllerDashboard($vault);
	check($dashboard->queryValues(['view'=>'resources','node'=>'first'])===['samples'=>$expected]
		&& $dashboard->queryValues(['view'=>'resources','node'=>'second'])===['samples'=>[]],'A firewall resource query returned the wrong samples.');
	ResourceHistory::observe($history,null,$now+86400);
	check(ResourceHistory::listing($history,$now+86400)===[] && $history['resources']===[],'Expired resource data was retained.');
	$order = [];
	$poll = new ControllerPolling($vault,$store,static function (array $target) use (&$order): array {
		$order[]=$target['node'];
		$v = (object)['node'=>$target['node'],'role'=>'monitor','hostname'=>'test-node','version'=>'2.0','revision'=>str_repeat('c',64)];
		// A 2xx reply from the incorrect node cannot prove that the claimed origin is alive.
		if ($target['node'] === 'second') $v->node = 'first';
		return [200,(object)['data'=>(object)['values'=>$v]]];
	});
	check($poll->one($now) && $poll->one($now) && !$poll->one($now) && $order === ['first','second'],'Poll fairness or replay changed.');
	$nodes=$vault->inspect(static fn(array $db): array=>$db['nodes']);
	check(ControllerPolling::management($nodes['first'],$now)==='Online' && ControllerPolling::management($nodes['second'],$now)==='Unreachable',
		'Heartbeat identity did not gate reachability.');
	$display = (new WallDisplay($vault))->values();
	check($display['counts']['Online'] === 1 && $display['counts']['Unreachable'] === 1 && $display['lastPoll'] === $now
		&& !str_contains(json_encode($display), 'synthetic') && !str_contains(json_encode($display), 'first'),
		'The wall display did not isolate aggregate observations from the inventory.');
	$bucket = intdiv($now,1800);
	check($nodes['first']['pulse'] === [$bucket=>true] && $nodes['second']['pulse'] === [$bucket=>false]
		&& $nodes['first']['lastPath'] === 'wireguard' && !isset($nodes['second']['lastPath']),
		'Pulse or last authenticated route disagreed with the heartbeat.');
	check(ControllerPolling::management($nodes['first'],$now+301)==='Status stale','Last observation did not expire.');
	check($poll->one($now+60,false) && $order===['first','second'],'Disabled overlay sent credentials over an unconfigured path.');
	FreeSense\Fleet\PinnedConnection::cloudflare($store,'[fd11:2233:4455:6677::11]:8444',$pin,8192);
	check($poll->one($now+60,false) && $order===['first','second','second'],'Configured bridge did not poll with WireGuard disabled.');
	$events=$vault->inspect(static fn(array $db): array=>$db['activity']);
	check(array_column($events,'action')===['Connection lost'],'Repeated failure raised another outage.');
	$recovered=new ControllerPolling($vault,$store,static function(array $target): array {
		$values=(object)['node'=>$target['node'],'role'=>'monitor','hostname'=>'test-node','version'=>'2.0','revision'=>str_repeat('c',64)];
		return [200,(object)['data'=>(object)['values'=>$values]]];
	});
	check($recovered->one($now+120,false) && $recovered->one($now+120,false),'Recovery probe did not run.');
	$events=$vault->inspect(static fn(array $db): array=>$db['activity']);
	check(array_column($events,'action')===['Connection lost','Connection recovered'],'No recovery transition for the verified node.');
	$alerts = new ControllerAlerts($vault);
	$settings = fn(): array => $vault->inspect(static fn(array $db): array => ControllerAlerts::settings($db));
	$alerts->configure($settings()['alertRevision'],true);
	$vault->transaction(static function(array &$db): void {
		ActivityLog::record($db, 'Connection lost', 'Sensitive office label', 'Unavailable');
		ActivityLog::record($db, 'Group created', 'Private group');
	});
	try {
		$alerts->deliver($now,static fn()=>throw new RuntimeException('Simulated inbox failure.'));
		throw new LogicException('Failed delivery returned success.');
	} catch (RuntimeException) {}
	$sent = [];
	$send = static function(...$args) use (&$sent): void { $sent[] = $args; };
	check(!$alerts->deliver($now + 5,$send) && $alerts->deliver($now + 61,$send) && !$alerts->deliver($now + 62,$send),
		'Notification retry or acknowledgement failed.');
	check(count($sent)===1 && $sent[0][0] === \FreeSense\Notifications\Severity::Critical
		&& $sent[0][1] === 'Fleet: Connection lost' && !str_contains(json_encode($sent), 'Sensitive office label'),
		'System notifications exposed Fleet inventory.');
	$alerts->configure($settings()['alertRevision'],false);
	$sample = ['at'=>$now, 'uptime'=>0, 'load'=>0, 'memory'=>0, 'disk'=>101, 'secret'=>'discard'];
	$health = \FreeSense\Fleet\NodeHealth::sample($sample,$now);
	check($health['uptime'] === 0 && $health['load'] === 0 && $health['memory'] === 0 && $health['disk'] === null
		&& !isset($health['secret']) && \FreeSense\Fleet\NodeHealth::sample($sample,$now + 601) === null,
		'Resource observations lost genuine zeroes, exposed private fields or retained a stale sample.');
	$counts = \FreeSense\Fleet\NodeHealth::gatewayCounts([['state'=>'online','gateway'=>'private'],['state'=>'unknown']]);
	$gatewaySample = \FreeSense\Fleet\NodeHealth::sample(['gateways'=>(object)$counts]+$sample,$now);
	check($gatewaySample['gateways']['online'] === 1 && $gatewaySample['gateways']['unavailable'] === 1
		&& !str_contains(json_encode($gatewaySample), 'private'), 'Fleet gateway counts did not preserve the System state boundary.');
	$inventory=['at'=>$now,'channel'=>'stable','installed'=>'2.0.0','offered'=>'2.0.1','disabled'=>false];
	check(FreeSense\Fleet\NodeUpdateInventory::sample($inventory+['secret'=>'discard'],$now)===$inventory
		&& FreeSense\Fleet\NodeUpdateInventory::sample($inventory,$now+3601)===null
		&& FreeSense\Fleet\NodeUpdateInventory::sample(['offered'=>'bad input']+$inventory,$now)===null,
		'Update inventory accepted stale or malformed catalogue data.');
	$plan = ['install'=>1,'change'=>2,'remove'=>0,'downgrade'=>false,'removesSystem'=>false,
		'channelOffered'=>true,'bootEnvironment'=>true,'automaticRollback'=>true,'reboot'=>true];
	check(\FreeSense\Fleet\NodeUpdateInventory::sample($inventory+['plan'=>(object)($plan+['internal'=>'private'])],$now)['plan'] === $plan
		&& \FreeSense\Fleet\NodeUpdateInventory::sample($inventory+['plan'=>['install'=>-1]+$plan],$now)['plan'] === null,
		'Fleet update plan was not validated and projected.');
	$vault->transaction(static function(array &$db):void {
		unset($db['nodes']['second']);
		$db['nodes']['first']['role']='managed';
		unset($db['nodes']['first']['lastScan'],$db['nodes']['first']['claimUntil']);
	});
	$wire=['active'=>true,'until'=>$now+3600,'reason'=>'Local only','by'=>'Local operator'];
	$pausePoll=new ControllerPolling($vault,$store,static function(array $target) use (&$wire):array {
		$v=(object)['node'=>$target['node'],'role'=>$target['role'],'hostname'=>'test-node','version'=>'2.0','revision'=>str_repeat('c',64),'changePause'=>(object)$wire];
		return [200,(object)['data'=>(object)['values'=>$v]]];
	});
	$pausePoll->one($now+900);
	$observed=static fn()=>$vault->inspect(static fn(array $db)=>$db['nodes']['first']['observation']['changePause']);
	check($observed()===['active'=>true,'until'=>$now+3600],'The controller exposed or lost suspension fields.');
	$wire=['active'=>false,'until'=>'untrusted'];$pausePoll->one($now+1000);
	check($observed()===null,'The controller accepted malformed suspension metadata.');
	$wire=['active'=>true,'until'=>$now+3600];$pausePoll->one($now+1100);
	$wire=['active'=>false,'until'=>null];$pausePoll->one($now+1200);
	$actions=$vault->inspect(static fn(array $db)=>array_column($db['activity'],'action'));
	check(count(array_keys($actions,'Controller changes suspended',true))===1 && count(array_keys($actions,'Controller changes resumed',true))===1,
		'Controller suspension transitions were missed or repeated.');
	echo "Fleet claims, fair polling, authenticated identity, bridge selection and stale status passed.\n";
} finally {
	$entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $f) $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
	rmdir($dir);
}
