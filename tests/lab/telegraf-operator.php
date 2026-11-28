<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.telemetry.test'
	|| trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
$mode = $argv[1] ?? '';
if ($mode === 'init') {
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>router</hostname><domain>telemetry.test</domain></system></freesense>');
	echo PHP_VERSION, "\n";
	exit;
}
if (!in_array($mode,['graphite','plain','influx','status','apply','disable'],true)) exit(64);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$write = $mode !== 'status';
$proc = null;
try {
	$store->editDocument(static function(DOMDocument $doc) use ($secret, $write): void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected private fixture configuration.');
		$system = $doc->getElementsByTagName('system')->item(0);
		$user = $system->appendChild($doc->createElement('user'));
		$page = 'page-services-telegraf';
		foreach ([['name','telemetry-fixture'],['priv',$page],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		$scope = $write ? 'packages.telegraf:write' : 'packages.telegraf:read';
		foreach (['username'=>'telemetry-fixture','id'=>'000000000001','scopes'=>$scope,'hash'=>hash('sha256',$secret)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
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
		$headers = ["$verb /api/v1/packages/telegraf$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body = '';
		if ($op !== '') {
			$body = json_encode($payload, JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.telegraf.$op",'Content-Length: '.strlen($body));
		}
		stream_set_timeout($socket,15);
		fwrite($socket,implode("\r\n",$headers)."\r\n\r\n".$body);
		$response = stream_get_contents($socket,131072);
		fclose($socket);
		[$head,$bytes] = array_pad(explode("\r\n\r\n",$response,2),2,'');
		if (str_contains($bytes,substr(file_get_contents('/tmp/metrics-fixture-secret'),0,32))
			|| str_contains($bytes, $secret)) throw new RuntimeException('A confidential fixture value appeared in a response.');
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

	$current=$values['revision'];
	if ($mode === 'status') {
		$request('/apply','apply',['revision'=>$current],403);
		if (array_key_exists('password',$values) || array_key_exists('credential',$values)) throw new RuntimeException('Unexpected confidential response field.');
		echo json_encode(['draft'=>$current,'enabled'=>$values['enabled'],'hasPassword'=>$values['hasPassword'],'status'=>$values['status'],
			'read_only_apply'=>403],JSON_THROW_ON_ERROR),"\n";
	} elseif ($mode === 'apply') {
		$request('/apply','apply',['revision'=>str_repeat('0',64)],409);
		$request('/apply','apply',['revision'=>$current]);
		echo $current,"\n";
	} else {
		$fields=['enabled'=>$mode!=='disable','interval'=>1,'shortHostname'=>true,'netstat'=>false];
		if ($mode === 'graphite' || ($mode==='disable' && $values['output']==='graphite')) {
			$fields+=['output'=>'graphite','host'=>'192.0.2.2','port'=>12003,'prefix'=>'fixture','timeout'=>2];
		} elseif ($mode==='plain') {
			$fields+=['output'=>'influxdb','transport'=>'http','host'=>'192.0.2.2','port'=>18080,'database'=>'metrics'];
		} else {
			$fields+=['output'=>'influxdb','transport'=>'https','host'=>'collector.telemetry.test','port'=>18443,'database'=>'metrics','username'=>'operator'];
			if ($mode==='influx') $fields['password']=file_get_contents('/tmp/metrics-fixture-secret');
		}
		$update('/settings','save',$fields);
		echo $values['revision'],"\n";
	}
} finally {
	if (is_resource($proc)) {proc_terminate($proc);proc_close($proc);}
	$store->editDocument(static function(DOMDocument $doc):void{
		foreach (['restapi','user'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
