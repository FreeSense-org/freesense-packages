<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Softflowd\FlowPolicy;
use FreeSense\Packages\Softflowd\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
// The native service classes behind Settings::runtime() load on FreeBSD (the portable path never reaches them).
spl_autoload_register(static function (string $name): void {
	$ns = 'FreeSense\\Packages\\Softflowd\\';
	$file = dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-softflowd/files/usr/local/FreeSense/lib/Packages/Softflowd/' . substr($name, strlen($ns)) . '.php';
	if (str_starts_with($name, $ns) && is_file($file)) {
		require $file;
	}
});
$lib = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-softflowd/files/usr/local/FreeSense/lib/Packages/Softflowd';
require "$lib/FlowPolicy.php";
require "$lib/Settings.php";

function checkExport(bool $condition, string $reason): void {
	if (!$condition) throw new RuntimeException($reason);
}
function refuseExport(callable $operation, string $type): void {
	try { $operation(); } catch (Throwable $error) {
		if ($error instanceof $type) return;
		throw $error;
	}
	throw new LogicException('Unexpectedly accepted export policy.');
}
$dir = sys_get_temp_dir().'/freesense-softflowd-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if><descr>Office</descr></lan>'
		.'<opt1><if>em2</if></opt1></interfaces><installedpackages><preserve>yes</preserve></installedpackages></freesense>');
	$page = new Settings($store);
	$write = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save',$fields,$doc));
	$first = $page->values();
	checkExport(!$first['configured'] && !$first['enabled'] && $first['roles'] === [] && $first['roleDevices'] === ['wan'=>'em0','lan'=>'em1'],
		'Fresh policy selected a capture or collector.');
	$fields = ['enabled'=>true,'roles'=>['lan','wan'],'host'=>'2001:0db8::10','port'=>2055,'sample'=>0,'maxflows'=>65536,'hoplimit'=>255,
		'version'=>'10','biflows'=>true,'flowtracking'=>'ether','flowtimestamp'=>'nano','timeout_tcp_rst'=>5,'timeout_maxlife'=>0,'timeout_expint'=>0,
		'revision'=>$first['revision']];
	foreach ([['host'=>'collector.example'],['host'=>'192.0.2.0/24'],['port'=>0],['sample'=>-1],['maxflows'=>65537],
		['roles'=>[]],['roles'=>['wan','wan']],['roles'=>['opt1']],['roles'=>array_fill(0,17,'lan')],['version'=>'9'],['flowtracking'=>'all'],
		['flowtimestamp'=>'timespec'],['timeout_tcp_rst'=>'3'],['timeout_maxlife'=>-1],['timeout_general'=>2147483648],['hoplimit'=>256]] as $change) {
		refuseExport(fn() => $write($change+$fields),InvalidField::class);
	}
	refuseExport(fn() => $write(['capture_filter'=>'udp']+$fields),InvalidArgumentException::class);
	$noHost = $fields; unset($noHost['host']); refuseExport(fn() => $write($noHost),InvalidField::class);
	checkExport($first['revision'] === $page->values()['revision'],'An invalid submission wrote a draft.');
	$before = $write($fields);
	checkExport($before['host'] === '2001:db8::10' && $before['indices'] === [
		['index'=>1,'role'=>'lan','device'=>'em1','current'=>true], ['index'=>2,'role'=>'wan','device'=>'em0','current'=>true]
	], 'Reviewed order or canonical collector changed.');
	$active = FlowPolicy::fromDocument($store->document());
	$active->requireBindings($store->document());
	$receipt = $active->record();
	checkExport(FlowPolicy::fromRecord(json_decode(json_encode($receipt,JSON_THROW_ON_ERROR),true,flags:JSON_THROW_ON_ERROR))->record() === $receipt,
		'Durable approval replay changed.');
	foreach ([['bindings'=>['wan'=>'em0','lan'=>'em1']],['bindings'=>['lan'=>'em1','wan'=>'em1']],
		['bindings'=>['lan'=>'../em1','wan'=>'em0']], ['raw'=>true]] as $corruption) {
		refuseExport(fn() => FlowPolicy::fromRecord($corruption+$receipt),InvalidArgumentException::class);
	}
	checkExport($active->arguments() === ['-n','[2001:db8::10]:2055','-v','10','-T','ether','-A','nano','-b','-m','65536','-L','255',
		'-t','maxlife=0','-t','expint=0','-t','tcp.rst=5'],'Export option values or boundaries changed.');
	checkExport($before['revision'] === $page->values()['revision'] && str_contains($store->read(),'<preserve>yes</preserve>'),'Unrelated package or round trip changed.');
	refuseExport(fn() => $write($fields),DomainException::class);
	foreach (['psamp','1','5','9','10'] as $version) {
		$input = ['host'=>'192.0.2.2','version'=>$version,'sample'=>5,'flowtimestamp'=>'omit']+$fields;
		unset($input['revision'],$input['biflows']);
		$args = FlowPolicy::draft($input,$store->document())->arguments();
		checkExport(in_array('192.0.2.2:2055',$args,true) && !in_array('-A',$args,true) && in_array('-s',$args,true) && $args[3] === $version,'Version/sampling/IPv4 boundary');
	}
	$store->update(static fn(string $xml): string => str_replace('<if>em1</if>','<if>em3</if>',$xml));
	$stale = $page->values();
	checkExport(!$stale['indices'][0]['current'] && $stale['indices'][0]['device'] === 'em1' && $stale['roleDevices']['lan'] === 'em3','An old approval followed a new device.');
	refuseExport(fn() => $active->requireBindings($store->document()),InvalidField::class);
	refuseExport(fn() => $write(['revision'=>$before['revision']]+$fields),DomainException::class);
	$changed = $write(['revision'=>$stale['revision']]+$fields);
	checkExport($changed['indices'][0]['current'] && $changed['indices'][0]['device'] === 'em3','Reviewed rebind did not take effect.');
	$off = $write(['enabled'=>false, 'roles'=>[], 'sample'=>0, 'version'=>'10','flowtracking'=>'full','flowtimestamp'=>'sec','revision'=>$changed['revision']]);
	checkExport($off['configured'] && !$off['enabled'] && $off['indices'] === [] && !isset($off['host']),'Disabled export kept a live configuration.');
	refuseExport(fn() => FlowPolicy::fromDocument($store->document())->arguments(),DomainException::class);
	$bad = $store->document();
	$bad->getElementsByTagName('softflowd')->item(0)->textContent = '{"settings":{},"settings":{},"bindings":{}}';
	refuseExport(fn() => FlowPolicy::fromDocument($bad),InvalidArgumentException::class);
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
echo "softflowd defaults, typed collector, NetFlow formats, bounds, ordered capture approval, stale bindings and scoped saves passed.\n";
