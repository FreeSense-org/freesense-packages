<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\{ControllerPolicies, ControllerVault};

require dirname(__DIR__,2) . '/freesense/src/usr/local/FreeSense/autoload.php';
spl_autoload_register(static function (string $name): void {
	$prefix = 'FreeSense\\Packages\\Fleet\\';
	if (str_starts_with($name, $prefix)) require dirname(__DIR__) . '/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/' . substr($name, strlen($prefix)) . '.php';
});
function policyCheck(bool $ok, string $reason): void {
	if (!$ok) throw new RuntimeException($reason);
}
$dir = sys_get_temp_dir() . '/fleet-policies-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$prefix = dirname(__DIR__) . '/sysutils/FreeSense-pkg-Fleet/files/usr/local';
	$page = FreeSense\Http\Packages\PackageRegistration::installed($prefix)['fleet-policies'];
	$secret = str_repeat('T', 43);
	foreach ([['page-status-fleet-policies','packages.fleet-policies:read',true,false],
		['page-status-fleet-policies','packages.fleet-policies:write',true,true],
		['page-status-fleet-dashboard','packages.fleet-policies:write',false,false]] as [$grant,$scope,$read,$write]) {
		$document = FreeSense\Config\ConfigurationDocument::parse('<freesense format="2.0"><system><user><name>operator</name><uid>2000</uid><scope>user</scope>'
			. '<priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system><restapi><enable/><apitoken><id>000000000001</id>'
			. '<username>operator</username><hash>'.hash('sha256',$secret).'</hash><scopes>'.$scope.'</scopes></apitoken></restapi></freesense>');
		$identity = FreeSense\Auth\ApiIdentity::authenticate($document, 'Bearer fsk_000000000001_'.$secret, time());
		policyCheck($identity !== null && $page->allowed($identity) === $read && $page->allowed($identity, true) === $write, 'Independent policy grant and scope.');
	}
	$now = strtotime('2026-11-30 12:00 UTC');
	$vault = new ControllerVault($dir . '/config');
	$policies = new ControllerPolicies($vault);
	$vault->transaction(static function (array &$db) use ($now): void {
		$db['groups'][1] = ['id'=>1, 'name'=>'Field', 'members'=>['a']];
		$db['nodes'] = ['a'=>['label'=>'A','lastSeen'=>$now,'lastPoll'=>$now,'observation'=>['sshKeyOnly'=>false,'updates'=>[
			'at'=>$now,'channel'=>'devel','installed'=>'2.0_2','offered'=>null,'disabled'=>false]]], 'b'=>['label'=>'B']];
		$db['backups']['one'] = ['node'=>'a','time'=>$now - 86400];
	});
	$write = static function (string $op, array $fields) use ($policies,$now): void {
		$policies->change($op,$fields+['revision'=>$policies->view($now)['revision']],$now);
	};
	$policy = ['name'=>'Base','targets'=>['all'],'ssh'=>true,'minimum'=>'2.0_1','pinned'=>'2.0_2','channel'=>'devel','days'=>1,'enabled'=>true];
	$write('save',$policy);
	$first = $policies->view($now);
	$checks = $first['nodes'][0]['checks'];
	policyCheck($checks === ['SEC-001'=>'Fails','VER-001'=>'Pass','VER-002'=>'Pass','VER-004'=>'Pass','OPS-010'=>'Pass'], 'Typed rules and epoch/revision ordering.');
	policyCheck($first['nodes'][1]['checks']['SEC-001'] === 'Unknown' && $first['nodes'][1]['checks']['OPS-010'] === 'Fails', 'Missing facts distinguished from a missing controller archive.');
	$write('exception',['node'=>'a','rule'=>'SEC-001','reason'=>'Maintenance','until'=>'2026-11-30']);
	policyCheck($policies->view($now)['nodes'][0]['checks']['SEC-001'] === 'Exception', 'Firewall exception was not applied.');
	try { $policies->change('save',$policy+['revision'=>$first['revision']],$now); throw new LogicException('Stale save accepted.'); } catch (DomainException) {}
	$write('end',['node'=>'a','rule'=>'SEC-001']);
	policyCheck($policies->view($now)['nodes'][0]['checks']['SEC-001'] === 'Fails', 'Withdrawal was not immediate.');
	$write('exception',['node'=>'a','rule'=>'SEC-001','reason'=>'Temporary','until'=>'2026-11-30']);
	$later = strtotime('2026-12-01 00:00 UTC');
	$vault->transaction(static function (array &$db) use ($later): void { $db['nodes']['a']['lastSeen'] = $db['nodes']['a']['lastPoll'] = $later; });
	policyCheck($policies->view($later)['nodes'][0]['checks']['SEC-001'] === 'Fails', 'UTC expiry boundary was not respected.');
	$write('save',['targets'=>['g:1'],'pinned'=>'2.1','name'=>'Group baseline']+$policy);
	policyCheck($policies->view($now)['nodes'][0]['checks']['VER-002'] === 'Fails', 'Specific group rule should override fleet rule.');
	$write('save',['targets'=>['g:1'],'pinned'=>'2.2','name'=>'Group conflict']+$policy);
	policyCheck($policies->view($now)['nodes'][0]['checks']['VER-002'] === 'Conflict', 'Same level disagreement hidden.');
	$write('save',['targets'=>['n:a'],'pinned'=>'2.0_2','name'=>'Node override']+$policy);
	policyCheck($policies->view($now)['nodes'][0]['checks']['VER-002'] === 'Pass', 'Node-specific override did not resolve conflict.');
	policyCheck($policies->view($later+3601)['nodes'][0]['checks']['VER-002'] === 'Unknown', 'Stale package observation should be unknown.');
	foreach ([['until'=>'2026-02-31'],['until'=>'2026-11-29'],['node'=>'missing']] as $invalid) {
		try {
			$write('exception',$invalid+['node'=>'a','rule'=>'SEC-001','reason'=>'Review','until'=>'2026-12-01']);
			throw new LogicException('Invalid exception accepted.');
		} catch (InvalidArgumentException|DomainException) {}
	}
	echo "Fleet audit evidence, target priority, conflicts, archive age, scoped exceptions, UTC expiry and stale writes passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
