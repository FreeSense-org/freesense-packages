<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{DashboardForm, FormError};
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Web\{DashboardLayout,PackageWidget};

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
function checkWidget(bool $condition,string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
$root=realpath(sys_get_temp_dir()).'/fs-nut-widget-'.bin2hex(random_bytes(8));
$prefix="$root/prefix"; $dir="$prefix/share/FreeSense/web-packages";
mkdir($dir,0700,true); mkdir("$root/config",0700);
try {
	$store=new ConfigurationStore("$root/config");
	$key=str_repeat('A',43);
	$xml='<freesense format="2.0"><system><user><name>reader</name><uid>62</uid><priv>page-dashboard-all</priv><priv>page-services-nut</priv>'
		.'<priv>page-system-restapi-keys</priv></user></system><restapi><enable/><apitoken><id>000000000001</id><username>reader</username>'
		.'<hash>'.hash('sha256',$key).'</hash><scopes>packages.nut:read</scopes></apitoken></restapi></freesense>';
	$store->save($xml);
	$authorize=static fn(DOMDocument $doc)=>ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$key,time())??throw new RuntimeException('Missing identity.');
	$read=static function() use($store,$authorize,$prefix): array {
		$actor=$authorize($store->document());
		$widgets=PackageWidget::visible(PackageRegistration::installed($prefix),$actor);
		return (new DashboardLayout($store->directory,$actor,$widgets))->read();
	};
	$save=static fn(array $before,array $rows)=>DashboardForm::Save->execute($store,['revision'=>$before['revision'],'widgets'=>$rows],$authorize,$prefix);
	$none=$read();
	checkWidget(!isset($none['catalogue']['pkg-nut']),'Absent package leaked a widget.');
	$original=dirname(__DIR__).'/sysutils/FreeSense-pkg-nut/files/usr/local/share/FreeSense/web-packages/nut.json';
	copy($original,"$dir/nut.json");
	$base=$read();
	$meta=$base['catalogue']['pkg-nut']??[];
	checkWidget(($meta['title']??null)==='UPS' && $meta['every']===10 && $meta['sizes']===['sm','md','lg'] && !$meta['copies'],'Wrong UPS definition.');
	$row=['id'=>str_repeat('c',32),'type'=>'pkg-nut','size'=>'md','collapsed'=>false];
	$wide=$save($base,[$row]);
	checkWidget($wide['widgets']===[$row],'Package widget did not persist.');
	foreach ([['size'=>'xl'],['type'=>'pkg-forged'],['showDown'=>true]] as $bad) {
		try { $save($wide,[array_replace($row,$bad)]); throw new LogicException('Invalid optional widget accepted.'); }
		catch (FormError $e) { checkWidget($e->status===422,'Wrong validation result.'); }
	}
	unlink("$dir/nut.json");
	$removed=$read();
	checkWidget($removed['widgets']===[] && !isset($removed['catalogue']['pkg-nut']),'Removed package leaked stored settings.');
	try { $save($wide,[]); throw new LogicException('Reused removed capability approval.'); }
	catch (FormError $e) { checkWidget($e->status===409,'Wrong stale response.'); }
	$quick=['id'=>str_repeat('b',32),'type'=>'quick-actions','size'=>'sm','collapsed'=>true];
	$save($removed,[$quick]);
	copy($original,"$dir/nut.json");
	checkWidget($read()['widgets']===[$row,$quick],'Reinstallation did not restore the private widget placement.');
	foreach ([['packages.nut:read','status:read'],['page-services-nut','page-system-gateways'],['page-dashboard-all','page-system-gateways']] as [$from,$to]) {
		$store->save(str_replace($from,$to,$xml));
		checkWidget(!isset($read()['catalogue']['pkg-nut']),'Missing dashboard, package grant or package scope permitted discovery.');
	}
	$broken=json_decode(file_get_contents($original)); $broken->dashboardWidget->every=0;
	file_put_contents("$dir/nut.json",json_encode($broken,JSON_THROW_ON_ERROR));
	$registration=PackageRegistration::installed($prefix)['nut']??null;
	checkWidget($registration?->pagePath==='/services/ups' && $registration->widget===null,'A bad widget withdrew the management page.');
	$template=json_decode(file_get_contents($original))->dashboardWidget;
	foreach ([['every'=>0],['sizes'=>['sm','sm']],['module'=>'other'],['title'=>str_repeat('x',49)],['description'=>"invalid\nlabel"]] as $bad) {
		try { PackageWidget::parse((object)array_replace(get_object_vars($template),$bad),'nut'); throw new LogicException('Invalid widget metadata accepted.'); }
		catch (InvalidArgumentException) {}
	}
	echo "Optional UPS dashboard grant and package scope, registration bounds, stale layouts, hidden rows and reinstall recovery passed.\n";
} finally {
	$files=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) {
		if ($file->isDir()) rmdir($file->getPathname()); else unlink($file->getPathname());
	}
	rmdir($root);
}
