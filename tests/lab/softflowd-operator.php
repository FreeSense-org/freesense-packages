<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Softflowd\Settings;

if (PHP_OS!=='FreeBSD' || php_uname('n')!=='router.flow.test'
	|| trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store=new ConfigurationStore('/cf/conf/freesense');
$settings=new Settings($store);
$mode=$argv[1]??'';
if ($mode==='init') {
	$root='<freesense format="2.0"><interfaces>';
	foreach (['lan','opt1','wan'] as $i=>$role) {
		$nic=$argv[2+$i];
		if (!preg_match('/^epair[0-9]+a$/D',$nic)) exit(64);
		$ip=['192.0.2.1','198.51.100.1','203.0.113.1'][$i];
		$root.="<$role><enable/><if>$nic</if><ipaddr>$ip</ipaddr><subnet>24</subnet></$role>";
	}
	$store->initialize();
	$store->save($root.'</interfaces></freesense>');
	echo PHP_VERSION,"\n";
	exit;
}
function fields(string $version,string $revision): array {
	$port=$version==='alternate'?2056:2055;
	if ($version==='alternate') $version='5';
	$roles=$version==='5'?['lan','opt1']:['lan'];
	return ['enabled'=>$version!=='off','roles'=>$roles,'host'=>$version==='10'?'2001:db8:3::2':'203.0.113.2',
		'port'=>$port,'sample'=>0,'version'=>$version==='off'?'5':$version,'flowtracking'=>'full',
		'flowtimestamp'=>$version==='10'?'milli':'omit',...($version==='10'?['biflows'=>true]:[]),'timeout_expint'=>1,
		'timeout_udp'=>5,'maxflows'=>512,'revision'=>$revision];
}
if ($mode==='save') {
	$draft=$store->editDocument(static fn(DOMDocument $doc):array=>
		$settings->execute('save',fields($argv[2],Settings::snapshot($doc)['revision']),$doc));
	echo $draft['revision']??Settings::snapshot($store->document())['revision'],"\n";
	exit;
}
if ($mode==='diagnose') {
	try {
		$store->withLockedDocument(fn(DOMDocument $doc)=>(new FreeSense\Packages\Softflowd\FlowService($store))->apply($doc,Settings::snapshot($doc)['revision']));
	} catch (Throwable $failure) {
		do { fwrite(STDERR,$failure->getMessage().' ['.basename($failure->getFile()).':'.$failure->getLine()."]\n");} while ($failure=$failure->getPrevious());
	}
	exit;
}
if ($mode!=='http') exit(64);
$secret=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
$prefix='/usr/local';
$proc=null;
try {
	$store->editDocument(static function(DOMDocument $doc) use($secret):void {
		if ($doc->getElementsByTagName('user')->length || $doc->getElementsByTagName('restapi')->length) throw new RuntimeException('Expected an isolated fixture configuration.');
		$system=$doc->documentElement->appendChild($doc->createElement('system'));
		$user=$system->appendChild($doc->createElement('user'));
		foreach ([['name','flow-lab'],['priv','page-services-softflowd'],['priv','page-system-restapi-keys']] as [$k,$v]) $user->appendChild($doc->createElement($k,$v));
		$rest=$doc->documentElement->appendChild($doc->createElement('restapi'));$rest->appendChild($doc->createElement('enable'));
		$token=$rest->appendChild($doc->createElement('apitoken'));
		foreach (['username'=>'flow-lab','id'=>'000000000001','scopes'=>'packages.softflowd:write','hash'=>hash('sha256',$secret)] as $k=>$v) $token
			->appendChild($doc->createElement($k,$v));
	});
	$listen=stream_socket_server('tcp://127.0.0.1:0');$addr=stream_socket_get_name($listen,false);fclose($listen);
	$void=['file','/dev/null','a'];
	$proc=proc_open(['/bin/sh',"$prefix/sbin/freesense-web",explode(':',$addr)[1]],[['file','/dev/null','r'],$void,$void],$pipes);
	$request=static function(string $verb,string $path,string $op,array $data=[]) use($addr,$secret):array {
		$s=false;for ($i=0;$i<40 && !$s;$i++) { $s=@stream_socket_client("tcp://$addr",timeout:0.1);if (!$s) usleep(50000); }
		if (!$s) throw new RuntimeException('Fixture management server did not start.');
		$headers=["$verb /api/v1/packages/softflowd$path HTTP/1.1","Host: $addr",'Connection: close',"Authorization: Bearer fsk_000000000001_$secret"];
		$body='';
		if ($op!=='') {
			$body=json_encode($data,JSON_THROW_ON_ERROR);
			array_push($headers,"Origin: http://$addr",'Content-Type: application/json',"X-FreeSense-Command: package.softflowd.$op",'Content-Length: '.strlen($body));
		}
		stream_set_timeout($s,12);
		fwrite($s,implode("\r\n",$headers)."\r\n\r\n".$body);$r=stream_get_contents($s,131072);fclose($s);
		[$head,$raw]=array_pad(explode("\r\n\r\n",$r,2),2,'');
		$json=json_decode($raw,true);
		if (!preg_match('~^HTTP/1\.[01] (\d+)~',$head,$m)||$m[1]!=='200') throw new RuntimeException('Fixture HTTP '.$op.' returned '
			.($m[1]??'no status').' '.($json['error']['code']??'').' '.implode(',',array_keys($json['error']['fields']??[])));
		return $json['data'];
	};
	$read=$request('GET','','')['values'];
	if ($read['status']['running']) throw new RuntimeException('Fixture should start with capture disabled.');
	$request('PUT','/settings','save',fields('5',$read['revision']));
	$saved=$request('GET','','')['values'];
	if ($saved['status']['running'] || array_column($saved['indices'],'role')!==['lan','opt1']) throw new RuntimeException(
		'Saving unexpectedly activated capture or changed indices.');
	$request('PUT','/apply','apply',['revision'=>$saved['revision']]);
	$active=$request('GET','','')['values']['status'];
	if (!$active['running'] || $active['revision']!==$saved['revision']
		|| array_column($active['workers'],'role')!==['lan','opt1']) throw new RuntimeException(
		'HTTP did not confirm the requested two native capture workers.');
	echo $saved['revision'],"\n";
} finally {
	if (is_resource($proc)) { proc_terminate($proc);proc_close($proc); }
	$store->editDocument(static function(DOMDocument $doc):void {
		foreach (['restapi','system'] as $name) $doc->getElementsByTagName($name)->item(0)?->remove();
	});
}
