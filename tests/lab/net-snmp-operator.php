<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.snmp.test'
	|| trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
$mode = $argv[1] ?? '';
if ($mode === 'init') {
	$xml = '<freesense format="2.0"><interfaces>';
	foreach (['lan' => '192.0.2.1','wan' => '198.51.100.1'] as $role => $address) {
		$device = $argv[array_search($role, ['lan','wan'], true) + 2];
		if (!preg_match('/^epair[0-9]+a$/D', $device)) exit(64);
		$segment = $role === 'lan' ? 1 : 2;
		$xml .= "<$role><enable/><if>$device</if><ipaddr>$address</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:$segment::1</ipaddrv6><subnetv6>64</subnetv6></$role>";
	}
	$store->initialize();
	$store->save($xml . '</interfaces></freesense>');
	echo PHP_VERSION, "\n";
	exit;
}
if ($mode === 'diagnose') {
	try {
		$store->withLockedDocument(fn(DOMDocument $doc) => (new FreeSense\Packages\NetSnmp\AgentRuntime($store))
			->reconcile(FreeSense\Packages\NetSnmp\AgentPolicy::fromDocument($doc)));
	} catch (Throwable $error) {
		do { fwrite(STDERR,$error::class.' '.basename($error->getFile()).':'.$error->getLine()."\n"); } while ($error = $error->getPrevious());
	}
	exit;
}
if ($mode === 'hold-replacement') {
	$pidfile='/var/run/freesense-net-snmp/child.pid';
	$old=trim(file_get_contents($pidfile));
	if (!preg_match('/^[1-9][0-9]*$/D',$old)) exit(1);
	file_put_contents('/tmp/replacement-watcher','armed');
	$deadline=microtime(true)+10;
	do {
		clearstatcache(true,$pidfile);
		if (!is_file($pidfile) || trim((string)@file_get_contents($pidfile))!==$old) break;
		usleep(500);
	} while (microtime(true)<$deadline);
	if (microtime(true)>=$deadline) exit(1);
	$socket=stream_socket_server('udp://192.0.2.1:1162',$errno,$error,STREAM_SERVER_BIND);
	if (!$socket) exit(1);
	file_put_contents('/tmp/replacement-watcher','bound');
	sleep(20);
	exit;
}
if (!in_array($mode, ['enroll','rotate','reject','disable','status','withdraw','remove-polling'], true)) exit(64);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$write = $mode !== 'status';
$proc = null;
try {
	$store->editDocument(static function(DOMDocument $doc) use ($secret, $write): void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected private fixture configuration.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$user = $system->appendChild($doc->createElement('user'));
		$page = 'page-services-net-snmp';
		foreach ([['name','snmp-fixture'],['priv',$page],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		$scope = $write ? 'packages.net-snmp:write' : 'packages.net-snmp:read';
		foreach (['username'=>'snmp-fixture','id'=>'000000000001','scopes'=>$scope,'hash'=>hash('sha256',$secret)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
	});
	$listener = stream_socket_server('tcp://127.0.0.1:0');
	$addr = stream_socket_get_name($listener, false);
	fclose($listener);
	$discard = ['file','/dev/null','a'];
	$proc = proc_open(['/bin/sh','/usr/local/sbin/freesense-web',explode(':',$addr)[1]],[['file','/dev/null','r'],$discard,$discard],$pipes);
	$request = static function(string $path='', string $op = '', array $payload = [], int $expected = 200) use ($addr,$secret): array {
		$socket = false;
		for ($i = 0; $i < 40 && !$socket; $i++) {
			$socket = @stream_socket_client("tcp://$addr", timeout: 0.1);
			if (!$socket) usleep(50000);
		}
		if (!$socket) throw new RuntimeException('Fixture management server did not start.');
		$verb = $op === '' ? 'GET' : 'PUT';
		$headers = ["$verb /api/v1/packages/net-snmp$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body = '';
		if ($op !== '') {
			$body = json_encode($payload, JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.net-snmp.$op",'Content-Length: '.strlen($body));
		}
		stream_set_timeout($socket,15);
		fwrite($socket,implode("\r\n",$headers)."\r\n\r\n".$body);
		$response = stream_get_contents($socket,131072);
		fclose($socket);
		[$head,$bytes] = array_pad(explode("\r\n\r\n",$response,2),2,'');
		foreach (['auth1','priv1','community1','auth2','priv2','community2'] as $name) {
			$probe=trim(file_get_contents('/fixture-secrets/'.$name));
			if ($probe === '' || str_contains($bytes,$probe)) throw new RuntimeException('A protected test credential appeared in an HTTP response.');
		}
		$json = json_decode($bytes,true);
		if (!preg_match('~^HTTP/1\.[01] (\d+)~',$head,$m) || (int)$m[1] !== $expected)
			throw new RuntimeException("Fixture HTTP $path expected $expected, received ".($m[1]??'no status').' '.($json['error']['code']??'').' '
				.implode(',',array_keys($json['error']['fields']??[])));
		return $expected === 200 ? $json['data']['values'] ?? $json['data'] : [];
	};
	$values = $request('');
	$update = static function(string $path,string $op,array $fields) use ($request,&$values):void {
		$request($path,$op,['revision'=>$values['revision']] + $fields);
		$values = $request('');
	};
	$readSecret = static fn(string $name): string => trim(file_get_contents('/fixture-secrets/'.$name));
	$user = ['description'=>'Lab USM','name'=>'meter','baseOid'=>'.1.3.6.1.2.1.1'];
	$community = ['description'=>'Lab polling','source'=>'192.0.2.2/32','baseOid'=>'.1.3.6.1.2.1.1'];
	$apply = static fn() => $update('/apply','apply',[]);
	$general = static fn(bool $on, int $port): array => ['enabled'=>$on,'maxGetbulkRepeats'=>0,'maxGetbulkResponses'=>0,
		'bindings'=>[['role'=>'lan','transport'=>'udp','address'=>'192.0.2.1','port'=>$port],['role'=>'lan','transport'=>'udp6','address'=>'2001:db8:1::1','port'=>$port]]];
	if ($mode === 'enroll') {
		$update('/host','saveHost',['name'=>'Private-Polling-Agent','contact'=>'Operations Desk','location'=>'Private Wing','description'=>'Polling fixture']);
		$update('/users/save','saveUser',$user + ['authSecret'=>$readSecret('auth1'),'privSecret'=>$readSecret('priv1')]);
		$update('/users/save','saveUser',array_replace($user,['name'=>'engineclock','baseOid'=>'.1.3.6.1.6.3.10.2.1',
			'authSecret'=>$readSecret('clockAuth'),'privSecret'=>$readSecret('clockPriv')]));
		$update('/communities/save','saveCommunity',$community + ['community'=>$readSecret('community1')]);
		$update('/general','saveGeneral',$general(true,1161));
		$poll=$values;
		$apply();
		echo $poll['revision'],"\n";
	} elseif ($mode === 'rotate') {
		$update('/users/save','saveUser',$user + ['id'=>$values['users'][0]['id'],'authSecret'=>$readSecret('auth2'),'privSecret'=>$readSecret('priv2')]);
		$update('/communities/save','saveCommunity',$community + ['id'=>$values['communities'][0]['id'],'community'=>$readSecret('community2')]);
		$apply();
		echo $values['revision'],"\n";
	} elseif ($mode === 'reject') {
		$update('/general','saveGeneral',$general(true,1162));
		echo $values['revision'],"\n";
	} elseif ($mode === 'remove-polling') {
		$update('/users/remove','removeUser',['id'=>$values['users'][0]['id']]);
		$update('/communities/remove','removeCommunity',['id'=>$values['communities'][0]['id']]);
		$update('/general','saveGeneral',$general(true,1161));
		$apply();
		echo $values['revision'],"\n";
	} elseif ($mode === 'disable') {
		$update('/general','saveGeneral',$general(false,1161));
		echo $values['revision'],"\n";
	} elseif ($mode === 'withdraw') {
		$apply();
		echo $values['revision'],"\n";
	} else {
		$request('/apply','apply',['revision'=>$values['revision']],expected:403);
		$xml=$store->document()->saveXML();
		foreach (['auth1','priv1','community1','auth2','priv2','community2','clockAuth','clockPriv'] as $name) {
			if (str_contains($xml,$readSecret($name))) throw new RuntimeException('A protected test credential appeared in configuration XML.');
		}
		echo json_encode(['revision'=>$values['revision'],'observed'=>$values['status'],'read_only_apply'=>403,'xml_contains_credentials'=>false],JSON_THROW_ON_ERROR),"\n";
	}
} finally {
	if (is_resource($proc)) { proc_terminate($proc); proc_close($proc); }
	$store->editDocument(static function(DOMDocument $doc): void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
