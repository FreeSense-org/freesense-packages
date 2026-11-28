<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.bind.test'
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
if (in_array($mode, ['hold-now','hold-later'],true)) {
	$end=microtime(true)+12;
	if ($mode==='hold-later') {
		$path='/var/run/freesense-bind/child.pid';
		$old=trim(file_get_contents($path));
		if (!preg_match('/^[1-9][0-9]*$/D',$old)) exit(1);
		file_put_contents('/tmp/bind-armed','ready');
		do {
			clearstatcache(true,$path);
			if (trim((string)@file_get_contents($path))!==$old) break;
			usleep(500);
		} while (microtime(true)<$end);
	}
	$socket=stream_socket_server('udp://192.0.2.1:15354',flags:STREAM_SERVER_BIND);
	if (!$socket) exit(1);
	file_put_contents('/tmp/bind-holder','ready');
	while (microtime(true)<$end) {
		clearstatcache(true,'/tmp/bind-release');
		if (is_file('/tmp/bind-release')) exit(0);
		usleep(50000);
	}
	exit(1);
}
if (!in_array($mode, ['enroll','status','order-draft','enable','disable','apply','changeport'], true)) exit(64);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$write = $mode !== 'status';
$proc = null;
try {
	$store->editDocument(static function(DOMDocument $doc) use ($secret, $write): void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected private fixture configuration.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$user = $system->appendChild($doc->createElement('user'));
		$page = 'page-services-binddns';
		foreach ([['name','bind-fixture'],['priv',$page],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		$scope = $write ? 'packages.bind:write' : 'packages.bind:read';
		foreach (['username'=>'bind-fixture','id'=>'000000000001','scopes'=>$scope,'hash'=>hash('sha256',$secret)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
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
		$headers = ["$verb /api/v1/packages/bind$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body = '';
		if ($op !== '') {
			$body = json_encode($payload, JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.bind.$op",'Content-Length: '.strlen($body));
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

	$general = static fn(bool $enabled, int $port):array => ['enabled'=>$enabled, 'ipVersion'=>'both',
		'roles'=>['lan'],'port'=>$port,'hideVersion'=>true];
	if ($mode === 'enroll') {
		foreach (['narrow'=>['192.0.2.2/32'], 'wide'=>['192.0.2.0/24', '2001:db8:1::/64']] as $name=>$sources) {
			$entries = array_map(static fn(string $source):array => ['source'=>$source,'description'=>'Peer'], $sources);
			$update('/acls/save','saveAcl',['name'=>$name,'description'=>'View sources','entries'=>$entries]);
			$acl = $values['acls'][array_key_last($values['acls'])]['id'];
			$update('/views/save','saveView',['name'=>$name,'description'=>'Source view','matchAcls'=>[$acl]]);
			$view=$values['views'][array_key_last($values['views'])]['id'];
			$address = $name === 'narrow' ? '192.0.2.77' : '192.0.2.99';
			$address6 = $name === 'narrow' ? '2001:db8:1::77' : '2001:db8:1::99';
			$records=[['owner'=>'ns','type'=>'A','value'=>'192.0.2.1'],['owner'=>'www','type'=>'A','value'=>$address],
				['owner'=>'www','type'=>'AAAA','value'=>$address6],['owner'=>'note','type'=>'TXT','value'=>'sample; private "test" '.$name],
				['owner'=>'ns-'.$name,'type'=>'A','value'=>$address],['owner'=>'mail-'.$name,'type'=>'AAAA','value'=>$address6],
				['owner'=>'alias','type'=>'CNAME','value'=>'ns-'.$name.'.example.test'],
				['owner'=>'@','type'=>'MX','value'=>'mail-'.$name.'.example.test','priority'=>23],
				['owner'=>'@','type'=>'NS','value'=>'ns-'.$name.'.example.test']];
			$update('/zones/save','saveZone',['enabled'=>true,'name'=>'example.test','description'=>'Source view',
				'views'=>[$view],'ttl'=>60,'nameserver'=>'ns.example.test','mailbox'=>'operator@example.test',
				'serial'=>42,'refresh'=>3600,'retry'=>900,'expire'=>86400,'minimum'=>60,'records'=>$records]);
		}
		$update('/settings','saveGeneral',$general(true,15353));
		$current=$values['revision'];
		$request('/apply','apply',['revision'=>str_repeat('0',64)],409);
		$request('/apply','apply',['revision'=>$current]);
		echo $current,"\n";
	} elseif ($mode === 'order-draft') {
		$update('/views/order','orderViews',['ids'=>array_reverse(array_column($values['views'],'id'))]);
		echo $values['revision'],"\n";
	} elseif ($mode === 'apply') {
		$request('/apply','apply',['revision'=>$values['revision']]);
		echo $values['revision'],"\n";
	} elseif ($mode === 'status') {
		$request('/apply','apply',['revision'=>$values['revision']],403);
		echo json_encode(['draft'=>$values['revision'],'observed'=>$values['status'],'read_only_apply'=>403],JSON_THROW_ON_ERROR),"\n";
	} else {
		$update('/settings','saveGeneral',$general($mode!=='disable',$mode==='changeport' ? 15354 : 15353));
		echo $values['revision'],"\n";
	}
} finally {
	if (is_resource($proc)) { proc_terminate($proc); proc_close($proc); }
	$store->editDocument(static function(DOMDocument $doc): void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
