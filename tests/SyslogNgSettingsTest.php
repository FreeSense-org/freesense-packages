<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Packages\SyslogNg\{Raw,Settings,SyslogConfiguration,SyslogPolicy,SyslogRuntime,TlsMaterial};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once __DIR__.'/fixtures/RawGateFixture.php';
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
function logSaved(array $values): array { unset($values['status'],$values['advanced'],$values['issues']); return $values; }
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
		.'<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr></opt1></interfaces>'
		.'<ca><refid>0123456789abc</refid><descr>Lab CA</descr><crt>QUJD</crt></ca>'
		.'<cert><refid>1123456789abc</refid><descr>Receiver</descr><crt>Q0VSVA==</crt><prv>S0VZ</prv></cert>'
		.'<cert><refid>2123456789abc</refid><descr>No key</descr><crt>Q0VSVA==</crt></cert><syslog><retain>system-owned</retain></syslog></freesense>');
	$page = (new Settings($store,Raw::gate($directory.'/trust.json')))->forIdentity(rgIdentity(['page-services-syslogng','page-services-syslogng-advanced']));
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
		['roles',[]],['roles',['lan','lan']],['roles',['opt1']],['roles',['opt0']],['port',0],['port',65536],['protocol','sctp'],['certificate','1123456789abc'],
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
	// TLS receiver and custom objects (the pinned Advanced tab).
	$tls = ['enabled'=>true,'roles'=>['wan'],'protocol'=>'tls','port'=>6514,'dca'=>'0123456789abc','certificate'=>'1123456789abc'];
	$tlsSaved = $submit($tls);
	logCheck($tlsSaved['protocol'] === 'tls' && $tlsSaved['certificate'] === '1123456789abc' && array_keys($tlsSaved['availableCertificates']['cert']) === ['1123456789abc']
		&& array_keys($tlsSaved['availableCertificates']['ca']) === ['0123456789abc'],'The TLS identity was not kept or offered.');
	$tlsPolicy = SyslogPolicy::fromDocument($store->document());
	$rendered = SyslogConfiguration::render($tlsPolicy);
	logCheck(str_contains($rendered,'transport("tls") tls(key-file("/var/run/freesense-syslog-ng/tls.key") cert-file("/var/run/freesense-syslog-ng/tls.crt") ca-file("/var/run/freesense-syslog-ng/tls.ca"))'),
		'The TLS receiver was not rendered.');
	$material = (new TlsMaterial())->files($tlsPolicy,$store->document());
	logCheck($material === ['crt'=>'CERT','key'=>'KEY','ca'=>'ABC'] && (new TlsMaterial())->files(SyslogPolicy::fromDocument($store->document()),$store->document()) === $material,
		'The TLS files were not read from the certificate manager.');
	logCheck(SyslogRuntime::materialDigest($material) !== SyslogRuntime::materialDigest([]) && SyslogRuntime::materialDigest([]) === '','Unexpected material digest.');
	foreach ([['certificate'=>'2123456789abc'],['dca'=>'ffffffffffffff'],['dca'=>'aaaaaaaaaaaaa'],['certificate'=>'bad']] as $bad) {
		logRefuse(fn()=>$submit($bad+$tls),InvalidField::class);
	}
	$noCa = $tls;
	unset($noCa['dca']);
	logRefuse(fn()=>$submit($noCa+$fields),InvalidField::class,'dca');
	$udp = ['protocol'=>'udp','port'=>5140]+$tls;
	unset($udp['dca'],$udp['certificate']);
	$udpSaved = $submit($udp);
	logCheck($udpSaved['certificate'] === '' && $udpSaved['dca'] === '' && (new TlsMaterial())->files(SyslogPolicy::fromDocument($store->document()),$store->document()) === [],'A UDP receiver kept TLS material.');
	$objects = [['type'=>'source','name'=>'s_files','description'=>'Application log','parameters'=>"{ file(\"/var/log/app.log\"); }"],
		['type'=>'filter','name'=>'f_err','parameters'=>"{ level(err..emerg); };"],
		['type'=>'destination','name'=>'d_remote','parameters'=>"{ network(\"192.0.2.9\" transport(\"tcp\") port(514)); };"],
		['type'=>'log','name'=>'l_remote','parameters'=>"{ source(s_files); filter(f_err); destination(d_remote); };"],
		['type'=>'options','name'=>'opts','parameters'=>"{ flush-lines(5); };"]];
	$withObjects = $submit(['objects'=>$objects]+$udp);
	logCheck(count($withObjects['objects']) === 5 && $withObjects['objects'][0]['description'] === 'Application log','The objects were not kept.');
	$objectPolicy = SyslogPolicy::fromDocument($store->document());
	logCheck(SyslogPolicy::fromRecord($objectPolicy->record())->record() === $objectPolicy->record(),'Approved objects were not reproducible.');
	$config = SyslogConfiguration::render($objectPolicy->withObjectsConfirmed(true));
	logCheck(!str_contains($config,'flush-lines(1)') && str_contains($config,"\nlog { source(_DEFAULT); destination(_DEFAULT); };\ndestination d_remote { network("),'Options or default objects were rendered wrongly.');
	logCheck(strpos($config,"\ndestination d_remote ") < strpos($config,"\nfilter f_err ") && strpos($config,"\nfilter f_err ") < strpos($config,"\nlog { source(s_files)")
		&& str_contains($config,"\nsource s_files { file(\"/var/log/app.log\"); };\n") && str_contains($config,'source _DEFAULT { internal();'),'Objects were not sorted by type and name or lacked the closing semicolon.');
	$one = $objects[0];
	foreach ([[['type'=>'source','name'=>'_DEFAULT','parameters'=>'{ internal(); };']],[$one,$one],[['type'=>'source','name'=>'1bad','parameters'=>'{ };']],
		[['type'=>'tcp','name'=>'x','parameters'=>'{ };']],[['type'=>'source','name'=>'x','parameters'=>"{ }\x00;"]],[['type'=>'source','name'=>'x','parameters'=>"  "]],
		[['type'=>'source','name'=>'x','parameters'=>"{ };\n@include \"/etc/passwd\""]],[['type'=>'source','name'=>'x','parameters'=>str_repeat('x',4097)]],
		array_fill(0,33,$one)] as $bad) {
		logRefuse(fn()=>$submit(['objects'=>$bad]+$udp),InvalidField::class);
	}
	logCheck($submit($udp)['objects'] === [],'Clearing the objects failed.');
	foreach ([null,'/','/var/../log','relative','/var/log/'] as $badRoot) {
		logRefuse(fn()=>ScalarInput::validateDescriptor(['type'=>'string','maxBytes'=>20,'directoryRoot'=>$badRoot]),InvalidArgumentException::class);
	}
	echo "Syslog-ng defaults, typed archive and listener settings, isolated directories, IPv4 role ownership, stale drafts and withdrawal passed.\n";
} finally {
	foreach (array_diff(scandir($directory),['.','..']) as $name) unlink($directory.'/'.$name);
	rmdir($directory);
}
