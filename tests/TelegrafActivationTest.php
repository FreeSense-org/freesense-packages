<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Telegraf\{Settings,TelegrafConfiguration,TelegrafCredentials,TelegrafPolicy,TelegrafService,TelegrafWriter};

require dirname(__DIR__,2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-Telegraf/files/usr/local/FreeSense/lib/Packages/Telegraf';
foreach (['Raw','TelegrafPolicy','TelegrafCredentials','Settings','TelegrafConfiguration','TelegrafWriter','TelegrafRuntime','TelegrafService'] as $name) require "$lib/$name.php";

function checkExport(bool $ok, string $why): void { if (!$ok) throw new RuntimeException($why); }
function refuseExport(callable $call, string $expected): void {
	try { $call(); } catch (Throwable $e) { if ($e instanceof $expected) return; throw $e; }
	throw new RuntimeException('Expected telemetry service refusal.');
}
$dir = realpath(sys_get_temp_dir()) . '/fs-export-check-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.example</domain></system></freesense>');
	$doc = $store->document();
	$page = new Settings($store);
	$save = static fn(array $r): array => $page->execute('save',$r+['revision'=>Settings::snapshot($doc)['revision']],$doc);
	$render = new TelegrafConfiguration(new TelegrafCredentials($store));
	$live = null; $fail = null;
	$service = new TelegrafService($store,static function(?TelegrafPolicy $approved) use (&$live): bool {
		if ($live === null) return false;
		if ($approved?->record() !== $live->record()) throw new RuntimeException('Unexpected collector generation.');
		return true;
	},static function(?TelegrafPolicy $policy) use (&$live,&$fail): void {
		$live = $policy?->record()['enabled'] ? $policy : null;
		if ($live !== null && $live->record()['port'] === $fail) throw new RuntimeException('Injected post-start failure.');
	});
	checkExport($service->start($doc)['state'] === 'disabled','A fresh installation started a sender.');
	$graphite = ['enabled'=>true,'interval'=>2,'shortHostname'=>true,'netstat'=>true,'output'=>'graphite','host'=>'2001:db8::1','port'=>2003];
	$a = $save($graphite);
	checkExport(!$service->start($doc)['running'],'A draft caused outbound telemetry at boot.');
	$active = $service->apply($doc,$a['revision']);
	$graph = $render->render($live);
	foreach (['servers = ["[2001:db8::1]:2003"]','hostname = "edge"','prefix = "monitor"','[[inputs.netstat]]','interval = "2s"','timeout = "2s"'] as $line) {
		checkExport(str_contains($graph,$line),'The approved Graphite configuration changed.');
	}
	checkExport($active['output'] === ['type'=>'graphite','transport'=>'tcp','host'=>'2001:db8::1','port'=>2003]
		&& in_array('netstat',$active['inputs'],true) && !str_contains($graph,'[[outputs.influxdb]]'),'The status projection widened the approved output.');
	$bytes = file_get_contents($dir . '/telegraf-approved.json');
	$password = bin2hex(random_bytes(16)) . '$HOME"\\' . bin2hex(random_bytes(8));
	$https = ['enabled'=>true,'interval'=>3,'shortHostname'=>false,'netstat'=>false,'output'=>'influxdb','transport'=>'https',
		'host'=>'collector.example','port'=>8443,'database'=>'router','username'=>'collector','password'=>$password];
	$b = $save($https);
	refuseExport(fn() => $render->render(TelegrafPolicy::fromDocument($doc)),DomainException::class);
	$instance = bin2hex(random_bytes(16));
	$policy = TelegrafPolicy::fromDocument($doc);
	$influx = $render->render($policy,$instance);
	$target = $render->writer($policy);
	$credentialLine = 'user = "' . strtr('collector:' . $password,['\\'=>'\\\\','"'=>'\\"']) . '"';
	checkExport(!str_contains($influx,'collector.example') && !str_contains($influx,$password) && !str_contains($influx,'[[outputs.influxdb]]')
		&& str_contains($influx,'[[outputs.exec]]') && str_contains($influx,$instance),'The endpoint or credential reached the native plugin.');
	checkExport($target === 'url = "https://collector.example:8443/write?db=router"' . "\n" . 'proto = "=https"' . "\n" . $credentialLine . "\n",
		'The protected target did not retain its immutable authority and literal credential.');
	checkExport($render->writer($live) === null,'Graphite unexpectedly acquired an HTTP credential target.');
	refuseExport(fn() => TelegrafWriter::target('../target'),InvalidArgumentException::class);
	$service->stop();
	checkExport($service->start($doc) === $active,'Cold recovery accepted an unapproved destination.');
	refuseExport(fn() => $service->apply($doc,$a['revision']),DomainException::class);
	$fail = 8443;
	refuseExport(fn() => $service->apply($doc,$b['revision']),RuntimeException::class);
	checkExport($service->status() === $active && file_get_contents($dir . '/telegraf-approved.json') === $bytes,'Failed replacement lost the confirmed endpoint.');
	$doc->getElementsByTagName('hostname')[0]->textContent = 'new-edge';
	refuseExport(fn() => $service->start($doc),DomainException::class);
	checkExport($service->status()['state'] === 'stopped','An obsolete short hostname continued to send.');
	$doc->getElementsByTagName('hostname')[0]->textContent = 'edge';
	$fail = null;
	checkExport($service->apply($doc,$b['revision'])['running'],'A repaired destination did not resume.');
	$visible = json_encode($service->status(),JSON_THROW_ON_ERROR);
	checkExport(!str_contains($visible,$password) && !str_contains($visible,'credential')
		&& !str_contains(file_get_contents($dir . '/telegraf-approved.json'),$password),'A password entered public or durable activation output.');
	unset($https['password']);
	$off = $save(['enabled'=>false]+$https);
	checkExport($service->apply($doc,$off['revision'])['state'] === 'disabled' && !$service->start($doc)['running'],'Disabled telemetry resumed.');
	echo "Telegraf exporter scope, private config encoding, cold replay, failure compensation and disabled approval passed.\n";
} finally {
	foreach (glob($dir.'/telegraf-credentials/*') ?: [] as $file) unlink($file);
	if (is_dir($dir.'/telegraf-credentials')) rmdir($dir.'/telegraf-credentials');
	foreach (array_diff(scandir($dir),['.','..']) as $name) unlink($dir.'/'.$name);
	rmdir($dir);
}
