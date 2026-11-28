<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Tftp\{ListenerPolicy,ListenerProcess};
use FreeSense\Packages\NodeExporter\{ExporterPolicy,ExporterService};
use FreeSense\Packages\Softflowd\{FlowPolicy,FlowRuntime};
use FreeSense\System\PrivateServiceState;

if (PHP_OS!=='FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed'))!=='1') exit(64);
$mode=$argv[1]??'';
if ($mode==='flow-export' && php_uname('n')==='peer.launch.test') {
	$socket=stream_socket_server('udp://192.0.2.2:2055',flags:STREAM_SERVER_BIND);
	touch('/tmp/collector-ready');
	$read=[$socket];$write=$except=[];
	if (stream_select($read,$write,$except,22)!==1) exit(1);
	$data=stream_socket_recvfrom($socket,65535,0,$remote);
	if (!is_string($data) || strlen($data)<72 || !str_starts_with($remote,'192.0.2.1:')) exit(1);
	$head=unpack('nversion/ncount',$data);
	if ($head['version']!==5 || !$head['count'] || strlen($data)!==24+48*$head['count']) exit(1);
	echo json_encode($head+['bytes'=>strlen($data)],JSON_THROW_ON_ERROR),"\n";
	exit;
}
if (php_uname('n')!=='router.launch.test') exit(64);
$interface=$argv[2]??'';
if (!preg_match('/^epair[0-9]+a$/D',$interface)) exit(64);
if ($mode==='parent') {
	$socket=stream_socket_server('tcp://127.0.0.1:19422');
	$file=fopen('/tmp/private-parent-file','x+');
	$child=proc_open([PHP_BINARY,__FILE__,'start',$interface],[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['redirect',1],7=>$socket,31=>$file],$pipes);
	$output=stream_get_contents($pipes[1],8192);fclose($pipes[1]);
	if (proc_close($child)!==0) { fwrite(STDERR,$output);exit(1); }
	echo $output;exit;
}
require '/usr/local/FreeSense/autoload.php';
$tftp=new ListenerProcess('/var/run/freesense-tftp','/usr/local/libexec/in.tftpd','/tftpboot');
$exporter=new ExporterService();
$flow=new FlowRuntime();
if ($mode==='start') {
	$pid=getmypid();
	$seen=shell_exec('/usr/bin/procstat -f '.(int)$pid);
	if (is_string($seen)) file_put_contents('/tmp/caller-descriptors',$seen);
	$fileReadback=shell_exec('/usr/bin/fstat -p '.(int)$pid.' /tmp/private-parent-file');
	if (is_string($fileReadback)) file_put_contents('/tmp/caller-fstat',$fileReadback);
	if (!is_string($seen) || !is_string($fileReadback) || !preg_match('/\s31\s/',$fileReadback)
		|| !preg_match('/\s7\s+s\s.*127\.0\.0\.1:19422/',$seen)) {
		throw new RuntimeException('Caller did not receive both fixture descriptors.');
	}
	$tftp->start(ListenerPolicy::fromFields(['enabled'=>true,'address'=>'192.0.2.1','blockSize'=>1468,'logging'=>false]));
	$exporter->apply(ExporterPolicy::fromFields(['enabled'=>true,'port'=>19123,'collectors'=>['boottime','time']]));
	$policy=FlowPolicy::fromRecord(['settings'=>['enabled'=>true,'roles'=>['lan'],'host'=>'192.0.2.2','port'=>2055,'sample'=>0,
		'version'=>'5','flowtracking'=>'full','flowtimestamp'=>'sec'],'bindings'=>['lan'=>$interface]]);
	$flow->reconcile($policy);
	if ($tftp->active()===null || !$exporter->running() || count($flow->status($policy))!==1) throw new RuntimeException('The managed listeners did not verify.');
	echo "Three confirmed native owners started with deliberate parent FDs 7 and 31.\n";
} elseif ($mode==='scrape') {
	$socket=stream_socket_client('tcp://127.0.0.1:19123',timeout:2);stream_set_timeout($socket,3);
	fwrite($socket,"GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
	$response=stream_get_contents($socket,1048576);fclose($socket);
	if (!preg_match('~^HTTP/1\.[01] 200 ~',$response) || !preg_match('/^node_time_seconds \d/m',$response)) exit(1);
	echo "The approved loopback endpoint returned Prometheus node_time_seconds over HTTP 200.\n";
} elseif ($mode==='stop') {
	$tftp->stop();$exporter->stop();$flow->reconcile(null);
	if ($tftp->active()!==null || $exporter->running() || $flow->status(null)!==[]) exit(1);
	echo "All three owners stopped their recorded services.\n";
} else exit(64);
