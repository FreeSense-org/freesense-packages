<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Bind\{BindConfiguration,BindPolicy,BindService,Settings};

require dirname(__DIR__,2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/dns/FreeSense-pkg-bind/files/usr/local/FreeSense/lib/Packages/Bind';
foreach (['BindRecords','BindZone','BindPolicy','Settings','BindConfiguration','BindRuntime','BindService'] as $class) require "$lib/$class.php";

function checkBind(bool $condition, string $why): void { if (!$condition) throw new RuntimeException($why); }
function refusedBind(callable $work, string $expected): void {
	try { $work(); } catch (Throwable $e) { if ($e instanceof $expected) return; throw $e; }
	throw new RuntimeException('Expected authoritative service refusal.');
}

$dir = realpath(sys_get_temp_dir()) . '/fs-bind-check-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6></lan></interfaces></freesense>');
	$doc = $store->document();
	$editor = new Settings($store);
	$save = static fn(string $op,array $row): array => $editor->execute($op,$row + ['revision'=>Settings::snapshot($doc)['revision']],$doc);
	$link = static fn(string $name, array $addresses): array => ['name' => $name, 'mtu' => 1500, 'flags' => ['UP', 'BROADCAST', 'RUNNING'], 'addresses' => $addresses];
	$em1 = $link('em1', [['family' => 'inet', 'address' => '192.0.2.1', 'prefix' => 24], ['family' => 'inet6', 'address' => '2001:db8::1', 'prefix' => 64]]);
	$net = InterfaceSnapshot::fromRows([$em1]);
	$live = null; $deny = null;
	$service = new BindService($store, static function() use (&$net): InterfaceSnapshot { return $net; },
		static function(?BindPolicy $approval) use (&$live): bool {
			if ($live === null) return false;
			if ($live->record() !== $approval?->record()) throw new RuntimeException('Unexpected BIND server.');
			return true;
		},
		static function(?BindPolicy $policy) use (&$live,&$deny): void {
			$live = $policy?->general['enabled'] ? $policy : null;
			if ($live !== null && $live->general['port'] === $deny) throw new RuntimeException('Simulated native failure after previous shutdown.');
		});
	checkBind($service->start($doc)['state'] === 'disabled','A fresh installation opened a DNS service.');
	$general = ['enabled'=>true,'ipVersion'=>'both','roles'=>['lan'],'port'=>15353,'hideVersion'=>true];
	$empty = $save('saveGeneral',$general);
	refusedBind(fn() => $service->apply($doc,$empty['revision']),DomainException::class);
	$acl = $save('saveAcl',['name'=>'Office','description'=>'','entries'=>[['source'=>'192.0.2.0/24','description'=>'']]])['acls'][0]['id'];
	$view = $save('saveView',['name'=>'Inside','description'=>'','matchAcls'=>[$acl]])['views'][0]['id'];
	$zone = ['enabled'=>true,'name'=>'office.example','description'=>'','views'=>[$view],'ttl'=>3600,'nameserver'=>'ns.office.example',
		'mailbox'=>'dns.office.example','serial'=>43,'refresh'=>3600,'retry'=>600,'expire'=>86400,'minimum'=>60,'baseAddress'=>'192.0.2.33',
		'records'=>[['owner'=>'ns','type'=>'A','value'=>'192.0.2.1'],['owner'=>'ns','type'=>'AAAA','value'=>'2001:db8::1'],
			['owner'=>'alias','type'=>'CNAME','value'=>'ns.office.example'],['owner'=>'@','type'=>'MX','priority'=>10,'value'=>'ns.office.example'],
			['owner'=>'info','type'=>'TXT','value'=>'a;"\\']]];
	$a = $save('saveZone',$zone);
	$files = BindConfiguration::files(BindPolicy::fromDocument($doc));
	$file = $files['zone-' . $a['zones'][0]['id'] . '.db'];
	foreach (['@ IN SOA ns.office.example. dns.office.example. ( 43 3600 600 86400 60 )','@ IN NS ns.office.example.','@ IN A 192.0.2.33',
		'ns IN AAAA 2001:db8::1','@ IN MX 10 ns.office.example.','alias IN CNAME ns.office.example.','info IN TXT "\\097\\059\\034\\092"'] as $line) {
		checkBind(str_contains($file,$line),'Rendered zone data differs.');
	}
	foreach (['listen-on port 15353 { 192.0.2.1; };','listen-on-v6 port 15353 { 2001:db8::1; };','version none;',
		'allow-transfer { none; };','allow-update { none; };','controls {};','recursion no;','notify no;','allow-query-cache { none; };',
		'match-clients { "fs_' . $acl . '"; };','view "fs_denied" IN { match-clients { any; }; allow-query { none; }; };'] as $line) {
		checkBind(str_contains($files['named.conf'],$line),'Rendered authority or client view differs.');
	}
	checkBind(!$service->start($doc)['running'],'A saved draft started before approval.');
	$first = $service->apply($doc,$a['revision']);
	$bytes = file_get_contents($dir . '/bind-approved.json');
	checkBind($first['running'] && count($first['listeners']) === 2 && array_column($first['zones'],'serial') === [43]
		&& !isset($first['zones'][0]['records']), 'BIND status did not identify both approved listeners and the authoritative serial.');
	$b = $save('saveGeneral',['port'=>15354]+$general);
	$service->stop();
	checkBind($service->start($doc) === $first,'Cold recovery accepted an unapproved draft.');
	refusedBind(fn() => $service->apply($doc,$a['revision']),DomainException::class);
	$deny = 15354;
	refusedBind(fn() => $service->apply($doc,$b['revision']),RuntimeException::class);
	checkBind($service->status() === $first && file_get_contents($dir . '/bind-approved.json') === $bytes,'A failed replacement lost the previous authority.');
	$net = InterfaceSnapshot::fromRows([$em1, $link('em2', [['family' => 'inet', 'address' => '192.0.2.1', 'prefix' => 24]])]);
	refusedBind(fn() => $service->start($doc),DomainException::class);
	checkBind($service->status()['state'] === 'stopped','A conflicting interface retained the old authoritative listener.');
	$net = InterfaceSnapshot::fromRows([$em1]);
	checkBind($service->start($doc) === $first,'Restoring the original listeners did not restore the approved server.');
	$off = $save('saveGeneral',['enabled'=>false]+$general);
	checkBind($service->apply($doc,$off['revision'])['state'] === 'disabled' && !$service->start($doc)['running'],'A disabled BIND approval reopened.');
	echo "BIND authoritative configuration, escaped record data, separate approval, cold replay, compensation and native binding withdrawal passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $name) unlink($dir . '/' . $name);
	rmdir($dir);
}
