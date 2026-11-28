<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.zabbix.test'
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
if (!in_array($mode,['enable','change','disable','apply','status'],true)) exit(64);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$write = $mode !== 'status';
$proc = null;
try {
	$store->editDocument(static function(DOMDocument $doc) use ($secret, $write): void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected private fixture configuration.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$user = $system->appendChild($doc->createElement('user'));
		$page = 'page-services-zabbix-agent';
		foreach ([['name','zabbix-fixture'],['priv',$page],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		$scope = $write ? 'packages.zabbix-agent:write' : 'packages.zabbix-agent:read';
		foreach (['username'=>'zabbix-fixture','id'=>'000000000001','scopes'=>$scope,'hash'=>hash('sha256',$secret)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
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
		$headers = ["$verb /api/v1/packages/zabbix-agent$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body = '';
		if ($op !== '') {
			$body = json_encode($payload, JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.zabbix-agent.$op",'Content-Length: '.strlen($body));
		}
		stream_set_timeout($socket,15);
		fwrite($socket,implode("\r\n",$headers)."\r\n\r\n".$body);
		$response = stream_get_contents($socket,131072);
		fclose($socket);
		[$head,$bytes] = array_pad(explode("\r\n\r\n",$response,2),2,'');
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

	if ($mode==='status') {
		$request('/apply','apply',['revision'=>$values['revision']],403);
		echo json_encode(['revision'=>$values['revision'],'enabled'=>$values['enabled'],'status'=>$values['status'],'read_only_apply'=>403],JSON_THROW_ON_ERROR),"\n";
	} elseif($mode==='apply') {
		$request('/apply','apply',['revision'=>str_repeat('0',64)],409);
		$request('/apply','apply',['revision'=>$values['revision']]);
		echo $values['revision'],"\n";
	} else {
		$fields=['enabled'=>$mode!=='disable','servers'=>['192.0.2.2','2001:db8:1::2'],'hostname'=>'router.zabbix.test',
			'bindings'=>[['role'=>'lan','address'=>'192.0.2.1'],['role'=>'lan','address'=>'2001:db8:1::1']],
			'listenPort'=>$mode==='change'?18051:18050,'timeout'=>2,'startAgents'=>2];
		$update('/settings','save',$fields);
		echo $values['revision'],"\n";
	}
} finally {
	if (is_resource($proc)) { proc_terminate($proc); proc_close($proc); }
	$store->editDocument(static function(DOMDocument $doc): void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
