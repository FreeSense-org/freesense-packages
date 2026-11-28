<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if (PHP_OS!=='FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') exit(64);
$mode=$argv[1]??'';
$secretFile='/tmp/metrics-fixture-secret';
if ($mode==='generate' && php_uname('n')==='router.telemetry.test') {
	file_put_contents($secretFile,bin2hex(random_bytes(16)).'$"\\'.chr(36).'{HOME}'.bin2hex(random_bytes(8)));
	chmod($secretFile,0600);
	exit;
}
if ($mode==='config' && php_uname('n')==='router.telemetry.test') {
	$setting=$argv[2]??'';
	if (!in_array($setting,['valid','invalid','graphite'],true)) exit(64);
	$secret=file_get_contents($secretFile);
	$encoded=str_replace('$','\u0024',json_encode($secret,JSON_THROW_ON_ERROR));
	$base="[agent]\ninterval=\"1s\"\nflush_interval=\"1s\"\nomit_hostname=true\n[[inputs.mem]]\n";
	$output=$setting==='graphite'
		? "[[outputs.graphite]]\nservers=[\"192.0.2.2:12003\"]\nprefix=\"fixture\"\n"
		: "[[outputs.influxdb]]\nurls=[\"https://collector.telemetry.test:18443\"]\nusername=\"operator\"\npassword=$encoded\ndatabase=\"metrics\"\nskip_database_creation=true\ntimeout=\"2s\"\n";
	if ($setting==='invalid') $output.="\nunrecognized_expected_to_fail=true\n";
	file_put_contents('/cfg/metrics.conf',$base.$output);chmod('/cfg/metrics.conf',0600);
	exit;
}
if ($mode!=='collect' || php_uname('n')!=='peer.telemetry.test') exit(64);
$test=$argv[2]??'';
if (!in_array($test,['ok','slow','plain','redirect301','redirect302','redirect303','redirect307','redirect308','redirect-host','wrong-cert','target','graphite'],true)) exit(64);
$port=match($test){'target'=>18444,'graphite'=>12003,'plain'=>18080,default=>18443};
$dir='/tmp/'.$test;
$key=$test==='wrong-cert'?'other':'collector';
$tls=!in_array($test,['plain','graphite'],true);
$endpoint=$tls?'127.0.0.1:'.($port+10000):'192.0.2.2:'.$port;
$listener=stream_socket_server("tcp://$endpoint",$err,$msg);
if (!$listener) exit(1);
$server=null;
if ($tls) {
	$null=['file','/dev/null','a'];
	$server=proc_open(['/usr/local/bin/socat',"OPENSSL-LISTEN:$port,bind=192.0.2.2,reuseaddr,fork,cert=/certs/$key.crt,key=/certs/$key.key,verify=0","TCP4:$endpoint"],
		[0=>['file','/dev/null','r'],1=>$null,2=>$null],$pipes);
	if (!is_resource($server)) exit(1);
	for($i=0;$i<30;$i++) {if(str_contains((string)shell_exec('/usr/bin/sockstat -4lq'),'192.0.2.2:'.$port))break;usleep(50000);}
}
$expect='Basic '.base64_encode('operator:'.file_get_contents($secretFile));
$data=['connections'=>0,'tls'=>0,'requests'=>0,'authenticated'=>0,'write'=>0,'metrics'=>0,'database_queries'=>0,'other_peer'=>0];
touch($dir.'-ready');
$deadline=microtime(true)+90;
while (microtime(true)<$deadline && !is_file($dir.'-stop')) {
	file_put_contents($dir.'-live',json_encode($data,JSON_THROW_ON_ERROR));
	$read=[$listener];$write=$except=[];if (stream_select($read,$write,$except,0,100000)!==1) continue;
	$client=stream_socket_accept($listener,1,$remote);if (!$client) continue;
	$data['connections']++;
	if (!str_starts_with($remote,$tls?'127.0.0.1:':'192.0.2.1:')) {$data['other_peer']++;fclose($client);continue;}
	stream_set_timeout($client,2);
	if ($test==='graphite') {
		$until=microtime(true)+2;
		while (microtime(true)<$until && ($line=fgets($client,4096))!==false) {
			if (preg_match('/^fixture\.[A-Za-z0-9_.-]*mem\.[A-Za-z_]+ [-0-9.e+]+ [0-9]+$/iD',trim($line))) {$data['metrics']++;break;}
		}
		fclose($client);continue;
	}
	if ($tls) $data['tls']++;
	$first=fgets($client,8192);if (!$first) {fclose($client);continue;}
	$data['requests']++;$headers=[];
	for($i=0;$i<60;$i++){ $line=fgets($client,8192);if (!$line||trim($line)==='')break;[$name,$value]=array_pad(explode(':',$line,2),2,'');$headers[strtolower($name)]=trim($value);}
	if (hash_equals($expect,$headers['authorization']??'')) $data['authenticated']++;
	if (isset($headers['authorization'])) $data['authorization_headers']=($data['authorization_headers']??0)+1;
	if (str_contains($first,' /query')) $data['database_queries']++;
	if (str_contains($first,' /write?') && str_contains($first,'db=metrics')) $data['write']++;
	$readBytes=static function($client,int $length):string {
		$bytes='';while(strlen($bytes)<$length) {$part=fread($client,$length-strlen($bytes));if($part===false||$part==='')break;$bytes.=$part;}
		return $bytes;
	};
	$length=(int)($headers['content-length']??0);$body='';
	if (strtolower($headers['transfer-encoding']??'')==='chunked') {
		for($chunks=0;$chunks<512;++$chunks) {
			$line=fgets($client,64);if(!$line || !preg_match('/^[a-f0-9]{1,7}$/iD',$hex=trim($line)))break;
			$count=hexdec($hex);if(!$count||strlen($body)+$count>1048576)break;
			$body.=$readBytes($client,$count);if ($readBytes($client,2)!=="\r\n")break;
		}
	} elseif ($length>0 && $length<=1048576) $body=$readBytes($client,$length);
	$data['body_bytes']=($data['body_bytes']??0)+strlen($body);
	if (($headers['content-encoding']??'')==='gzip' && $body!=='') {
		$gzip=proc_open(['/usr/bin/gzip','-dc'],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','a']],$z);
		fwrite($z[0],$body);fclose($z[0]);$body=stream_get_contents($z[1],1048576);fclose($z[1]);proc_close($gzip);
	}
	if (str_contains($body,'mem ')||str_contains($body,'mem,')) $data['metrics']++;
	if ($test==='slow' && $data['authenticated']>0 && $data['metrics']>0) {
		touch('/tmp/slow-accepted');
		usleep(4250000);
	}
	$redirect=str_starts_with($test,'redirect');
	if ($redirect) {
		$dest=$test==='redirect-host'?'elsewhere.telemetry.test':'collector.telemetry.test';
		$code=match($test){'redirect301'=>'301 Moved Permanently','redirect302'=>'302 Found','redirect303'=>'303 See Other',
			'redirect308'=>'308 Permanent Redirect',default=>'307 Temporary Redirect'};
		$reply="HTTP/1.1 $code\r\nLocation: https://$dest:18444/write?db=metrics\r\n";
	} else $reply="HTTP/1.1 204 No Content\r\n";
	@fwrite($client,$reply."Content-Length: 0\r\nConnection: close\r\n\r\n");fclose($client);
}
file_put_contents($dir.'.json',json_encode($data,JSON_THROW_ON_ERROR));
if (is_resource($server)) {proc_terminate($server);proc_close($server);}
