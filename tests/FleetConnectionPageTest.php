<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Packages\Fleet\ConnectionPage;
use FreeSense\Packages\Fleet\ControllerKeys;
use FreeSense\Packages\Fleet\ControllerVault;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
$source = dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/';
foreach (['ControllerKeys','ControllerVault','ActivityLog','ConnectionPage'] as $name) require $source.$name.'.php';
function connectionCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
$dir = sys_get_temp_dir().'/fs-connection-page-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$config = $dir.'/config';
	$page = new ConnectionPage($config);
	connectionCheck($page->values()['nodes'] === [] && scandir($dir) === ['.','..'], 'Read created private state.');
	$vault = new ControllerVault($config);
	$id = 'node-'.bin2hex(random_bytes(8));
	$pin = bin2hex(random_bytes(32));
	$prefix = 'fd00112233445566';
	$vault->transaction(static function (array &$db) use ($id, $pin, $prefix): void {
		$db['identity'] = ['prefix' => $prefix];
		$db['nodes'][$id] = ['host' => 16, 'node' => $id, 'label' => 'Branch', 'hostname' => 'branch',
			'fingerprint' => $pin, 'callback' => 'TEST_PRIVATE_CALLBACK'];
	});
	$row = $page->values()['nodes'][0];
	connectionCheck($row['method'] === 'wireguard' && $row['port'] === null && !is_dir($dir.'/fleet-connections'), 'A missing profile did not default to WireGuard.');
	connectionCheck(!str_contains(json_encode($row), $pin) && !str_contains(json_encode($row), 'TEST_PRIVATE_CALLBACK'), 'Connection status leaked protected data.');
	$doc = new DOMDocument();
	$save = ['revision' => $row['revision'], 'node' => $id, 'method' => 'cloudflare', 'port' => 19000];
	$page->execute('save', $save, $doc);
	$next = $page->values()['nodes'][0];
	connectionCheck($next['method'] === 'cloudflare' && $next['port'] === 19000 && !isset($next['online']), 'Saving a profile did not project the configured method.');
	try { $page->execute('save', $save, $doc); throw new LogicException('Stale save accepted.'); } catch (DomainException) {}
	foreach ([['method' => 'wireguard'], ['port' => null], ['port' => 80], ['node' => 'unknown']] as $invalid) {
		try { $page->execute('save', $invalid + ['revision' => $next['revision']] + $save, $doc); throw new LogicException('Invalid profile accepted.'); } catch (InvalidField) {}
	}
	$origin = ControllerKeys::callbackAuthority($prefix, 16);
	PinnedConnection::cloudflare($config, $origin, $pin, 19001);
	try { $page->execute('save', ['revision' => $next['revision']] + $save, $doc); throw new LogicException('Concurrent CLI change overwritten.'); } catch (DomainException) {}
	$page->execute('save', ['node' => $id, 'method' => 'wireguard', 'revision' => $page->values()['nodes'][0]['revision']], $doc);
	connectionCheck(PinnedConnection::cloudflarePort($config, $origin, $pin) === null, 'Removing a path left an active loopback profile.');
	foreach (['direct'=>'192.0.2.2','tailscale'=>'100.100.10.2'] as $method=>$address) {
		$page->execute('save',['node'=>$id,'method'=>$method,'address'=>$address,'revision'=>$page->values()['nodes'][0]['revision']],$doc);
		$selected = $page->values()['nodes'][0];
		connectionCheck($selected['method'] === $method && $selected['address'] === $address && $selected['lastPath'] === null,'Configured network path is not a verified observation.');
		connectionCheck(PinnedConnection::forPeer($config,$origin,$pin)->method === $method,'TLS request lost its network profile.');
	}
	foreach ([['direct','127.0.0.1'],['direct','169.254.169.254'],['direct','192.0.2.2/24'],['tailscale','192.0.2.2'],['direct','ff02::1']] as [$method,$address]) {
		try { $page->execute('save',['node'=>$id,'method'=>$method,'address'=>$address,'revision'=>$selected['revision']],$doc); throw new LogicException('Invalid explicit address was accepted.'); } catch (InvalidField) {}
	}
	$page->execute('save',['node'=>$id,'method'=>'cloudflare','port'=>19002,'fallback'=>'wireguard','revision'=>$page->values()['nodes'][0]['revision']],$doc);
	$routes=PinnedConnection::forPeer($config,$origin,$pin);
	$ready=(object)['data'=>(object)['values'=>(object)['node'=>$id,'role'=>'managed']]];
	$events=[];
	$mode='down';
	$exchange=static function(PinnedConnection $route,string $verb,string $path,?array $body) use (&$events,&$mode,$ready): array {
		$events[]=[$route->method,$verb,$path];
		if ($route->method === 'cloudflare' && $mode==='down') throw new RuntimeException('Primary unreachable');
		if ($route->method === 'cloudflare' && $mode==='refused') return [403,(object)[]];
		if ($route->method === 'cloudflare' && $mode==='wrong') return [200,(object)['data'=>(object)['values'=>(object)['node'=>'wrong','role'=>'managed']]]];
		if ($verb==='POST' && $mode==='lost') throw new RuntimeException('Response lost after delivery');
		return [200,$ready];
	};
	$dns=FreeSense\Fleet\NodeCallback::DNS_PATH;
	$heartbeat=FreeSense\Fleet\NodeCallback::PATH;
	$request=static fn(string $method,bool $overlay=true): array=>$routes->nodeRequest($id,'managed',$method,$dns,'synthetic',$method==='GET'?null:['synthetic'=>true],$overlay,$exchange);
	connectionCheck($request('GET')[2]==='wireguard' && $events===[['cloudflare','GET',$dns],['wireguard','GET',$dns]],'Read fallback did not identify its actual path.');
	$events=[];
	connectionCheck($request('POST')[2]==='wireguard' && $events===[['cloudflare','GET',$heartbeat],['wireguard','GET',$heartbeat],['wireguard','POST',$dns]],'Write was not delivered once on a verified fallback.');
	$events=[];$mode='refused';
	connectionCheck($request('GET')[0]===403 && count($events)===1,'A denied read was routed around its policy.');
	$events=[];connectionCheck($request('POST')[0]===403 && $events===[['cloudflare','GET',$heartbeat]],'A refusal was bypassed with a second route.');
	foreach (['wrong','lost'] as $mode) {
		$events=[];
		try { $request('POST'); throw new LogicException('Unconfirmed write was marked successful.'); } catch (RuntimeException) {}
		$expected=$mode==='lost'?[['cloudflare','GET',$heartbeat],['cloudflare','POST',$dns]]:[['cloudflare','GET',$heartbeat]];
		connectionCheck($events===$expected,'An ambiguous write or wrong peer triggered another attempt.');
	}
	$events=[];$mode='down';
	try { $request('GET',false); throw new LogicException('Used an unavailable overlay.'); } catch (RuntimeException) {}
	connectionCheck($events===[['cloudflare','GET',$dns]],'Disabled overlay used as fallback.');
	PinnedConnection::forget($config,$origin,$pin);
	PinnedConnection::forget($config,$origin,$pin);
	connectionCheck(PinnedConnection::configured($config,$origin,$pin)['method'] === 'wireguard','Retirement failed to forget the custom path.');
	echo "Controller Fleet connection profile, read-only projection, concurrent update and removal passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
