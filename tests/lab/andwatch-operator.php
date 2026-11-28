<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Andwatch\Settings;

if (PHP_OS !== 'FreeBSD' || php_uname('n') !== 'router.andwatch.test'
	|| trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
$mode = $argv[1] ?? '';
if ($mode === 'init') {
	$xml = '<freesense format="2.0"><interfaces>';
	foreach (['lan' => '192.0.2.1', 'opt1' => '198.51.100.1', 'wan' => '203.0.113.1'] as $role => $address) {
		$device = $argv[array_search($role, ['lan', 'opt1', 'wan'], true) + 2];
		if (!preg_match('/^epair[0-9]+a$/D', $device)) exit(64);
		$xml .= "<$role><enable/><if>$device</if><ipaddr>$address</ipaddr><subnet>24</subnet></$role>";
	}
	$store->initialize();
	$store->save($xml . '</interfaces></freesense>');
	echo PHP_VERSION, "\n";
	exit;
}
function fields(string $mode, string $revision): array {
	$lan = ['role' => 'lan', 'notifications' => false, 'retentionDays' => '30', 'filterMode' => 'none'];
	$opt = array_replace($lan, ['role' => 'opt1', 'filterMode' => 'custom', 'customFilter' => $mode === 'invalid' ? 'arp and (' : 'arp']);
	return ['revision' => $revision, 'enabled' => $mode !== 'off', 'interfaces' => [$lan, $opt]];
}
if ($mode === 'save') {
	$settings = new Settings($store);
	$result = $store->editDocument(static fn(DOMDocument $doc): array =>
		$settings->execute('save', fields($argv[2], Settings::snapshot($doc)['revision']), $doc));
	echo $result['revision'], "\n";
	exit;
}
if ($mode === 'diagnose') {
	try {
		$store->withLockedDocument(fn(DOMDocument $doc) => (new FreeSense\Packages\Andwatch\MonitorService($store))
			->apply($doc, Settings::snapshot($doc)['revision']));
	} catch (Throwable $error) {
		do { fwrite(STDERR, $error->getMessage().' ['.basename($error->getFile()).':'.$error->getLine()."]\n"); } while ($error = $error->getPrevious());
	}
	exit;
}
if (!in_array($mode, ['http-setup', 'http-records'], true)) exit(64);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$setup = $mode === 'http-setup';
$proc = null;
try {
	$store->editDocument(static function(DOMDocument $doc) use ($secret, $setup): void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected private fixture configuration.');
		$system = $doc->documentElement->appendChild($doc->createElement('system'));
		$user = $system->appendChild($doc->createElement('user'));
		$page = $setup ? 'page-services-andwatch' : 'page-status-andwatch';
		foreach ([['name','andwatch-lab'],['priv',$page],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest = $doc->documentElement->appendChild($doc->createElement('restapi'));
		$rest->appendChild($doc->createElement('enable'));
		$token = $rest->appendChild($doc->createElement('apitoken'));
		$scope = $setup ? 'packages.andwatch:write' : 'packages.andwatch.status:read';
		foreach (['username'=>'andwatch-lab','id'=>'000000000001','scopes'=>$scope,'hash'=>hash('sha256',$secret)] as $k=>$v) $token->appendChild($doc->createElement($k,$v));
	});
	$listener = stream_socket_server('tcp://127.0.0.1:0');
	$addr = stream_socket_get_name($listener, false);
	fclose($listener);
	$discard = ['file','/dev/null','a'];
	$proc = proc_open(['/bin/sh','/usr/local/sbin/freesense-web',explode(':',$addr)[1]],[['file','/dev/null','r'],$discard,$discard],$pipes);
	$request = static function(string $path, string $op = '', array $payload = [], int $expected = 200) use ($addr,$secret): array {
		$socket = false;
		for ($i = 0; $i < 40 && !$socket; $i++) {
			$socket = @stream_socket_client("tcp://$addr", timeout: 0.1);
			if (!$socket) usleep(50000);
		}
		if (!$socket) throw new RuntimeException('Fixture management server did not start.');
		$verb = $op === '' ? 'GET' : 'PUT';
		$headers = ["$verb /api/v1/packages/andwatch$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body = '';
		if ($op !== '') {
			$body = json_encode($payload, JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.andwatch.$op",'Content-Length: '.strlen($body));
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
	if ($setup) {
		$before = $request('');
		$request('-status', expected: 403);
		if ($before['runtime']['running']) throw new RuntimeException('Expected disabled monitor.');
		$request('/settings','save',fields('on',$before['revision']));
		$saved = $request('');
		if ($saved['runtime']['running'] || array_column($saved['interfaces'],'role') !== ['lan','opt1']) throw new RuntimeException(
			'Save unexpectedly activated capture or changed selected roles.');
		$request('/apply','apply',['revision'=>$saved['revision']]);
		$active = $request('')['runtime'];
		if (!$active['running'] || $active['revision'] !== $saved['revision']
			|| array_column($active['workers'],'role') !== ['lan','opt1']) throw new RuntimeException('HTTP did not confirm both intended workers.');
		echo $saved['revision'], "\n";
	} else {
		$request('', expected:403);
		$request('-status?role=wan', expected:422);
		$request('-status?role=lan&mode=regex&search=%5B', expected:422);
		$q = '-status?role=lan&field=ipAddress&mode=text&search=192.0.2.2&history=';
		$current = $request($q.'current');
		$history = $request($q.'historical');
		$opt = $request('-status?role=opt1');
		if (array_column($current['availableInterfaces'],'role') !== ['lan','opt1'] || $current['historical'] || !$history['historical']
			|| array_column($current['records'],'macAddress') !== [$argv[2]] || count($history['records']) !== 2
			|| !in_array($argv[3],array_column($history['records'],'macAddress'),true) || !in_array($argv[2],array_column($history['records'],'macAddress'),true)
			|| !in_array('198.51.100.2',array_column($opt['records'],'ipAddress'),true)
				|| in_array('2001:db8:2::2',array_column($opt['records'],'ipAddress'),true)) throw new RuntimeException(
				'HTTP query differed from expected scoped native history.');
		echo json_encode(['current'=>$current['records'],'history'=>$history['records'],'opt'=>$opt['records'],'deniedSettings'=>403,
			'deniedRole'=>422,'invalidRegex'=>422],JSON_THROW_ON_ERROR),"\n";
	}
} finally {
	if (is_resource($proc)) { proc_terminate($proc); proc_close($proc); }
	$store->editDocument(static function(DOMDocument $doc): void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
