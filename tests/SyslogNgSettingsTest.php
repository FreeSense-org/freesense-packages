<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Packages\SyslogNg\{Settings,SyslogPolicy};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
// The native service classes behind Settings::runtime() load on FreeBSD (the portable path never reaches them).
spl_autoload_register(static function (string $name): void {
	$ns = 'FreeSense\\Packages\\SyslogNg\\';
	$file = dirname(__DIR__) . '/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg/' . substr($name, strlen($ns)) . '.php';
	if (str_starts_with($name, $ns) && is_file($file)) {
		require $file;
	}
});
$lib = dirname(__DIR__).'/sysutils/FreeSense-pkg-syslog-ng/files/usr/local/FreeSense/lib/Packages/SyslogNg';
require "$lib/SyslogPolicy.php";
require "$lib/Settings.php";

/** Drop the live service state, which is not part of the saved draft. */
function logSaved(array $values): array { unset($values['status']); return $values; }
function logCheck(bool $ok,string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function logRefuse(callable $operation,string $type,?string $field=null): void {
	try { $operation(); }
	catch (Throwable $failure) {
		if (!$failure instanceof $type || ($field !== null && !($failure instanceof InvalidField && $failure->field === $field))) throw $failure;
		return;
	}
	throw new RuntimeException('Invalid Syslog-ng setting accepted.');
}

$directory = realpath(sys_get_temp_dir()).'/syslogng-draft-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
		.'<ipaddrv6>2001:db8::1</ipaddrv6></lan><wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4></wan>'
		.'<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr></opt1></interfaces><syslog><retain>system-owned</retain></syslog></freesense>');
	$page = new Settings($store);
	$first = $page->values();
	logCheck($first['roles'] === [] && !$first['enabled'] && $first['port'] === 5140 && $first['protocol'] === 'udp'
		&& $first['logDirectory'] === '/var/syslog-ng' && $first['logFile'] === 'default.log' && $first['archiveFrequency'] === 'daily'
		&& $first['compress'] && $first['compression'] === 'gz' && $first['maxArchives'] === 30 && !$first['includeScl'],'Fresh receiver defaults changed.');
	logCheck(array_column($first['availableBindings'],'role') === ['lan','wan'],'Missing explicit WAN or offered a leased listener.');
	logCheck(array_unique(array_column(InterfaceBinding::internalListenerAddresses($store->document()),'role')) === ['lan'],'Other packages gained an uplink.');
	$fields = SyslogPolicy::fromDocument($store->document())->settings;
	$submit = fn(array $input): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save',
		$input+['revision'=>Settings::snapshot($doc)['revision']]+$fields,$doc));
	$authorized = $submit(['enabled'=>true,'roles'=>['wan','lan'],'protocol'=>'tcp','port'=>65535,'logDirectory'=>'/var/syslog-ng/East/zone-1',
		'logFile'=>'receiver.audit','maxArchives'=>365,'archiveFrequency'=>'weekly','compression'=>'bz2','includeScl'=>true]);
	logCheck($authorized === logSaved($page->values()) && array_column($authorized['listeners'],'device') === ['em1','em0'],'Explicit ordered targets did not survive the saved XML.');
	$saved = SyslogPolicy::fromDocument($store->document());
	$saved->requireBindings($store->document());
	logCheck(SyslogPolicy::fromRecord($saved->record())->record() === $saved->record(),'A confirmed input record cannot round-trip.');
	foreach ([
		['roles',[]],['roles',['lan','lan']],['roles',['opt1']],['roles',['opt0']],['port',0],['port',65536],['protocol','tls'],
		['maxArchives',366],['maxArchives',-1],['archiveFrequency','hourly'],['compression','xz'],['enabled',1],['includeScl','yes'],
		['logDirectory','/var/log'],['logDirectory','/var/syslog-ng-copy'],['logDirectory','/var/syslog-ng/../log'],['logDirectory','/var/syslog-ng/'],
		['logDirectory','/var/syslog-ng/.hidden'],['logDirectory','/var/syslog-ng//east'],['logFile','/var/log/messages'],['logFile','..'],
		['logFile',str_repeat('a',129)],['logDirectory','/var/syslog-ng/'.str_repeat('a',129)],
	] as [$name,$bad]) {
		logRefuse(fn() => $submit([$name=>$bad]+['enabled'=>true,'roles'=>['lan']]),InvalidField::class,$name);
	}
	logRefuse(fn()=>$submit(['extra'=>'unsupported']),InvalidArgumentException::class);
	logCheck(logSaved($page->values()) === $authorized,'A refused setting modified the draft.');
	logRefuse(fn()=>$submit(['revision'=>$first['revision']]),DomainException::class);
	$good = $saved->record();
	foreach (['device'=>'em0','family'=>'ipv6','address'=>'0.0.0.0','role'=>'lan','extra'=>true] as $key=>$bad) {
		$invalid = $good;
		$invalid['listeners'][0][$key] = $bad;
		logRefuse(fn()=>SyslogPolicy::fromRecord($invalid),InvalidField::class,'roles');
	}
	$store->update(fn(string $xml): string => str_replace('<ipaddr>198.51.100.1</ipaddr>','<ipaddr>192.0.2.1</ipaddr>',$xml));
	logCheck($page->values()['availableBindings'] === [],'A shared local address was offered to the collector.');
	logRefuse(fn()=>$saved->requireBindings($store->document()),InvalidField::class,'roles');
	logRefuse(fn()=>$submit(['revision'=>$authorized['revision']]),DomainException::class);
	$off = $submit(['enabled'=>false,'roles'=>['wan','lan'],'port'=>1,'maxArchives'=>0,'compress'=>false]);
	logCheck(!$off['enabled'] && $off['listeners'] === $authorized['listeners'],'Withdrawal adopted a new device or required a retired assignment.');
	logRefuse(fn()=>$submit(['enabled'=>true,'roles'=>['lan']]),InvalidField::class,'roles');
	$store->update(fn(string $xml): string=>str_replace('<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><upstream4>','<ipaddr>203.0.113.1</ipaddr><subnet>24</subnet><upstream4>',$xml));
	$rebound = $submit(['enabled'=>true,'roles'=>['wan']]);
	logCheck($rebound['listeners'][0]['address'] === '203.0.113.1','Explicit review did not bind the new address.');
	logCheck($store->document()->getElementsByTagName('retain')->item(0)->textContent === 'system-owned','Package settings changed System logging.');
	foreach ([null,'/','/var/../log','relative','/var/log/'] as $badRoot) {
		logRefuse(fn()=>ScalarInput::validateDescriptor(['type'=>'string','maxBytes'=>20,'directoryRoot'=>$badRoot]),InvalidArgumentException::class);
	}
	echo "Syslog-ng defaults, typed archive and listener settings, isolated directories, IPv4 role ownership, stale drafts and withdrawal passed.\n";
} finally {
	foreach (array_diff(scandir($directory),['.','..']) as $name) unlink($directory.'/'.$name);
	rmdir($directory);
}
