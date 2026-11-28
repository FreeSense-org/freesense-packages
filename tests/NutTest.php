<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Nut\Settings;
use FreeSense\Packages\Nut\UpsConfig;
use FreeSense\Packages\Nut\UpsStatus;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$lib=dirname(__DIR__).'/sysutils/FreeSense-pkg-nut/files/usr/local/FreeSense/lib/Packages/Nut';
foreach (['UpsConfig','UpsStatus','Settings'] as $type) { require "$lib/$type.php"; }
function upsCheck(bool $ok,string $why): void { if (!$ok) throw new RuntimeException($why); }
function upsReject(callable $fn,string $field): void {
	try { $fn(); } catch (InvalidField $e) { upsCheck($field===$e->field,"Incorrect UPS field $e->field."); return; }
	throw new LogicException('Invalid UPS settings accepted.');
}
$pub=['name'=>'rack_1','shutdown'=>'monitor','alerts'=>true];
$secret=bin2hex(random_bytes(12));
$local=bin2hex(random_bytes(24));
$options=['local_usb'=>['usbDriver'=>'usbhid-ups'],'local_serial'=>['serialDriver'=>'apcsmart','serialPort'=>'/dev/cuau1'],
	'local_generic'=>['serialPort'=>'/dev/cuaU0','genericType'=>22],'remote_nut'=>['host'=>'2001:db8::1','port'=>3494,'username'=>'monitor','password'=>$secret],
	'remote_apcupsd'=>['host'=>'ups.lab'],'remote_netxml'=>['host'=>'ups.lab','protocol'=>'https','username'=>'monitor','password'=>$secret],
	'remote_snmp'=>['host'=>'192.0.2.1','password'=>$secret],'dummy'=>[]];
foreach ($options as $mode=>$extras) {
	$c=UpsConfig::from(['mode'=>$mode]+$pub+$extras);
	$files=$c->files('/var/db/freesense-ups/config',$local);
	upsCheck(str_contains($files['upsmon.conf'],$mode==='remote_nut'?'secondary':'primary'),'Wrong monitor role.');
	upsCheck(!str_contains(json_encode($c->publicFields()),$secret),'Remote password in read model.');
	if ($mode==='remote_nut') {
		upsCheck(array_keys($files)===['upsmon.conf'] && $c->source()==='rack_1@[2001:db8::1]:3494','Remote monitor generated a server or incorrect endpoint.');
		$edited=['mode'=>$mode]+$pub+$extras;unset($edited['password']);
		upsCheck(UpsConfig::from($edited,$c)->publicFields()['hasPassword'],'Unchanged connection lost its saved password.');
		upsReject(fn()=>UpsConfig::from(['host'=>'other.test']+$edited,$c),'password');
	} else { upsCheck(!str_contains($files['upsd.users'],'instcmd') && str_contains($files['upsd.conf'],'127.0.0.1'),'NUT admin or network exposure.'); }
}
upsReject(fn()=>UpsConfig::from(['mode'=>'dummy','shutdown'=>'poweroff']+$pub),'shutdown');
upsReject(fn()=>UpsConfig::from(['mode'=>'local_serial','serialDriver'=>'apcsmart','serialPort'=>'/dev/null']+$pub),'serialPort');
upsReject(fn()=>UpsConfig::from(['mode'=>'remote_nut','host'=>"host\nname",'username'=>'mon','password'=>$secret]+$pub),'host');
upsReject(fn()=>UpsConfig::from(['mode'=>'dummy','password'=>$secret]+$pub),'password');
$status=UpsStatus::parse("ups.status: OB LB\nbattery.charge: 5\ndriver.parameter.password: $secret\n");
upsCheck($status['state']==='alert' && $status['summary']==='On battery, Low battery' && !str_contains(json_encode($status),$secret),'UPS alert or redaction failed.');
$dir=sys_get_temp_dir().'/nut-'.bin2hex(random_bytes(6));mkdir($dir,0700);
try {
	$s=new ConfigurationStore($dir);$s->initialize();$settings=new Settings($s);$first=$settings->values();
	$s->editDocument(fn($doc)=>$settings->execute('save',['revision'=>$first['revision'],'mode'=>'remote_nut']+$pub+$options['remote_nut'],$doc));
	upsCheck($settings->values()['hasPassword'] && !str_contains(json_encode($settings->values()),$secret),'Settings credential disclosure.');
	try { $s->editDocument(fn($doc)=>$settings->execute('save',$first,$doc)); throw new LogicException('Stale UPS revision accepted.'); } catch (DomainException) {}
	$s->editDocument(fn($doc)=>$settings->execute('save',['revision'=>$settings->values()['revision'],'mode'=>'disabled']+$pub,$doc));
	upsCheck($settings->values()['previous']['hasPassword'] && !str_contains(json_encode($settings->values()),$secret),'Disabled monitor lost its private saved connection.');
	$restore=$options['remote_nut']; unset($restore['password']);
	$s->editDocument(fn($doc)=>$settings->execute('save',['revision'=>$settings->values()['revision'],'mode'=>'remote_nut']+$pub+$restore,$doc));
	upsCheck($settings->values()['hasPassword'],'Unchanged prior endpoint lost its credential after resume.');
} finally {
	$it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($it as $entry) { $entry->isDir()?rmdir($entry->getPathname()):unlink($entry->getPathname()); }
	rmdir($dir);
}
echo "UPS eight native connection types, ownership of monitor decisions, credential retention, redaction, status flags and revisions passed.\n";
