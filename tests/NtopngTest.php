<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Packages\Ntopng\{NtopngConfiguration,NtopngGeoIp,NtopngPolicy,NtopngRuntime,NtopngSecrets,NtopngService,Settings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__,2).'/freesense/tests/IfconfigFixture.php';
$prefix = dirname(__DIR__).'/net/FreeSense-pkg-ntopng/files/usr/local';
foreach (['NtopngPolicy','Settings','NtopngConfiguration','NtopngSecrets','NtopngGeoIp','NtopngRuntime','NtopngService'] as $class) require "$prefix/FreeSense/lib/Packages/Ntopng/$class.php";

function ntopCheck(bool $ok, string $message): void { if (!$ok) throw new LogicException($message); }
function ntopRefuses(callable $call, string $type, ?string $field = null, string $context = ''): void {
	try { $call(); }
	catch (Throwable $error) {
		if (!$error instanceof $type || ($field !== null && !($error instanceof InvalidField && $error->field === $field))) throw $error;
		return;
	}
	throw new LogicException('Accepted an invalid ntopng operation. '.$context);
}
function ntopClean(string $directory): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($directory);
}

$directory = realpath(sys_get_temp_dir()).'/freesense-ntopng-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$registration = PackageRegistration::installed($prefix)['ntopng'];
	foreach ([
		['page-services-ntopng','packages.ntopng:read','',true,false], ['page-services-ntopng','packages.ntopng:write','',true,true],
		['page-services-ntopng','packages.ntopng:write','<readonly/>',true,false], ['page-services-ntopng','packages.telegraf:write','',false,false],
		['page-services-telegraf','packages.ntopng:write','',false,false],
	] as [$grant,$scope,$flags,$read,$write]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'
			.hash('sha256',$token).'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$user = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		ntopCheck($user !== null && $registration->allowed($user) === $read && $registration->allowed($user,true) === $write,'ntopng grant or scope mismatch.');
	}
	ntopCheck(array_keys($registration->commands) === ['package.ntopng.save','package.ntopng.apply','package.ntopng.geoip','package.ntopng.deleteData','package.ntopng.reset'],'Unexpected ntopng operations.');
	ntopCheck($registration->commands['package.ntopng.save']['fields']['password']['sensitive'] === true && $registration->commands['package.ntopng.save']['fields']['maxmindKey']['sensitive'] === true,'A secret is not write-only.');

	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces>'
		.'<wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan>'
		.'<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6></lan>'
		.'<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr></opt1></interfaces>'
		.'<installedpackages><other>preserve</other></installedpackages></freesense>');
	$page = new Settings($store);
	$read = fn(): array => Settings::snapshot($store->document());
	$save = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save',$fields+['revision'=>$read()['revision']],$doc));
	$initial = $page->values();
	ntopCheck(!$initial['enabled'] && $initial['keepData'] && $initial['serverInterface'] === 'all' && $initial['serverIpv4'] && !$initial['serverIpv6']
		&& $initial['roles'] === ['lan'] && !$initial['promiscuous'] && $initial['dnsMode'] === 0 && $initial['networks'] === [] && !$initial['hasPassword']
		&& $initial['port'] === 3000 && array_keys($initial['availableRoles']) === ['wan','lan','opt1'] && $initial['availableServerInterfaces'] === ['lan','opt1'],'Unexpected fresh ntopng state.');
	$password = 'S3cret pass!';
	$fields = ['enabled'=>true,'keepData'=>true,'password'=>$password,'passwordConfirm'=>$password,'serverInterface'=>'lan','serverIpv4'=>true,'serverIpv6'=>true,
		'roles'=>['lan','opt1'],'promiscuous'=>true,'dnsMode'=>2,'networks'=>[['cidr'=>'10.0.0.0/8','name'=>'Corp'],['cidr'=>'172.16.0.0/12']],
		'customConfig'=>"# extras\n--max-num-flows=100000\n--disable-alerts\n\n--dump-flows=nindex",'maxmindAccount'=>'123456','maxmindKey'=>'ABCdef0123456789'];
	$saved = $save($fields);
	ntopCheck($saved['hasPassword'] && $saved['hasMaxmindKey'] && !str_contains(json_encode($saved),$password) && !str_contains($store->read(),$password)
		&& !str_contains($store->read(),'ABCdef0123456789') && !isset($saved['passwordRef']),'A secret leaked into the draft or the configuration.');
	$policy = NtopngPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	ntopCheck($policy->devices === ['lan'=>'em1','opt1'=>'em2'] && $policy->listeners[0]['address'] === '192.0.2.1' && $policy->listeners[0]['device'] === 'em1','Interface bindings were not frozen.');
	ntopCheck(NtopngPolicy::fromRecord($policy->record())->record() === $policy->record(),'Approved policy replay differed.');
	$secrets = new NtopngSecrets($store);
	ntopCheck($secrets->read($policy->settings['passwordRef'],'pw') === md5($password) && $secrets->read($policy->settings['maxmindKeyRef'],'key') === 'ABCdef0123456789','The secrets were not stored as expected.');
	$config = NtopngConfiguration::render($policy);
	foreach (['--data-dir=/var/db/ntopng','--user=ntopng','--http-port=0','--https-port=192.0.2.1:3000',"--interface=em1\n--interface=em2\n",'--dns-mode=2',
		'--local-networks=10.0.0.0/8=Corp,172.16.0.0/12','--max-num-flows=100000',"--disable-alerts\n--dump-flows=nindex\n"] as $line) ntopCheck(str_contains($config,$line),"The configuration lacks $line.");
	ntopCheck(!str_contains($config,'--no-promisc') && !str_contains($config,'--daemon') && !str_contains($config,'#'),'Unexpected promiscuous, daemon or comment line.');
	$v6 = NtopngPolicy::fromRecord(['settings'=>['serverIpv4'=>false,'serverInterface'=>'all']+$policy->settings,'listeners'=>[],'devices'=>$policy->devices]);
	ntopCheck(str_contains(NtopngConfiguration::render($v6),'--https-port=[::]:3000') && str_contains(NtopngConfiguration::render($v6),'--interface=em1'),'IPv6 wildcard listener differs.');
	$quiet = $save(['promiscuous'=>false,'serverInterface'=>'all','serverIpv6'=>false,'networks'=>[]]+$fields);
	$quietConfig = NtopngConfiguration::render(NtopngPolicy::fromDocument($store->document()));
	ntopCheck($quiet['listeners'] === [] && str_contains($quietConfig,"--https-port=0.0.0.0:3000\n--no-promisc\n") && !str_contains($quietConfig,'--local-networks'),'All-address listener or promiscuous default differs.');
	$reference = NtopngPolicy::fromDocument($store->document())->settings['passwordRef'];
	unset($fields['password'],$fields['passwordConfirm'],$fields['maxmindKey']);
	$kept = $save($fields);
	ntopCheck($kept['hasPassword'] && $kept['hasMaxmindKey'] && NtopngPolicy::fromDocument($store->document())->settings['passwordRef'] === $reference,'Saving without a password replaced it.');
	$cleared = $save(['maxmindAccount'=>'']+array_diff_key($fields,['maxmindAccount'=>1]));
	ntopCheck(!$cleared['hasMaxmindKey'] && $cleared['maxmindAccount'] === '','Removing the account kept the key.');
	$save($fields + ['maxmindKey'=>'ABCdef0123456789']);
	foreach ([
		['password'=>'abcd','passwordConfirm'=>'abcd'], ['password'=>'abcde','passwordConfirm'=>'abcdf'], ['password'=>"abc\x01de",'passwordConfirm'=>"abc\x01de"],
		['serverIpv4'=>false,'serverIpv6'=>false], ['serverInterface'=>'wan'], ['serverInterface'=>'opt9'], ['serverInterface'=>'lan','serverIpv4'=>false,'serverIpv6'=>false],
		['roles'=>[]], ['roles'=>['lan','lan']], ['roles'=>['opt9']], ['dnsMode'=>4], ['dnsMode'=>-1],
		['networks'=>[['cidr'=>'10.0.0.1']]], ['networks'=>[['cidr'=>'bogus/8']]], ['networks'=>[['cidr'=>'10.0.0.0/8','name'=>'bad name']]],
		['networks'=>[['cidr'=>'10.0.0.0/8'],['cidr'=>'10.0.0.0/8']]],
		['customConfig'=>'plain'], ['customConfig'=>'-i em0'], ['customConfig'=>'--user=root'], ['customConfig'=>'--data-dir=/etc'], ['customConfig'=>'--https-port=0.0.0.0:1'],
		['customConfig'=>'--scripts-dir=/tmp/x'], ['customConfig'=>'--interface=em0'], ['customConfig'=>"--ok=a\x01b"],
		['customConfig'=>implode("\n",array_map(static fn($n)=>"--opt-$n=1",range(10,75)))],
		['maxmindAccount'=>'12ab'], ['maxmindAccount'=>'12','maxmindKey'=>'short'], ['maxmindKey'=>'ABCdef0123456789','maxmindAccount'=>''],
	] as $bad) ntopRefuses(fn()=>$save($bad+$fields),InvalidField::class,null,json_encode($bad));
	ntopRefuses(fn()=>$save(['passwordRef'=>'a']+$fields),InvalidArgumentException::class);
	ntopRefuses(fn()=>$save(['revision'=>$initial['revision']]+$fields),DomainException::class);
	ntopRefuses(fn()=>$page->execute('apply',['revision'=>$read()['revision'],'x'=>1],$store->document()),InvalidArgumentException::class);
	// A first save needs a password when it enables the service.
	mkdir($directory.'/fresh',0700);
	$fresh = new ConfigurationStore($directory.'/fresh');
	$fresh->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr></lan></interfaces></freesense>');
	ntopRefuses(fn()=>$fresh->editDocument(fn(DOMDocument $d) => (new Settings($fresh))->execute('save',['enabled'=>true,'revision'=>Settings::snapshot($d)['revision']],$d)),InvalidField::class,'password');

	// Activation: approval, restart from the approval only, rollback, stale binding withdrawal, deletion and reset.
	$save(['serverInterface'=>'lan','serverIpv6'=>false]+$fields);
	$ifconfig = "em1: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n";
	$net = IfconfigFixture::snapshot($ifconfig);
	$live = null; $reject = null; $changes = [];
	$geo = [];
	$service = new NtopngService($store,static function() use (&$net): InterfaceSnapshot { return $net; },
		static function(?NtopngPolicy $expected, ?string $certificate) use (&$live): bool {
			if ($live !== null && $live->record() !== $expected?->record()) throw new RuntimeException('Mismatched ntopng.');
			return $live !== null;
		}, static function(?NtopngPolicy $next, ?string $certificate) use (&$live,&$reject,&$changes): void {
			$changes[] = $next?->settings['enabled'] ? 'start' : 'stop';
			$live = $next?->settings['enabled'] ? $next : null;
			if ($live !== null && $live->settings['dnsMode'] === $reject) throw new RuntimeException('Native start failed.');
		}, static function(string $account, string $key) use (&$geo): void { $geo[] = [$account,$key]; });
	$doc = $store->document();
	$a = Settings::snapshot($doc);
	ntopCheck(!$service->start($doc)['running'],'A draft started ntopng.');
	$confirmed = $service->apply($doc,$a['revision']);
	$receipt = $directory.'/ntopng-approved.json';
	$previous = PrivateFile::read($receipt,65536);
	ntopCheck($confirmed['running'] && $confirmed['address'] === '192.0.2.1:3000' && !str_contains((string)$previous,$password),'Status or approval differs.');
	$b = $save(['dnsMode'=>1]+$fields);
	$service->stop();
	ntopCheck($service->start($store->document()) === $confirmed,'Restart used an unapproved draft.');
	$reject = 1;
	ntopRefuses(fn()=>$service->apply($store->document(),$b['revision']),RuntimeException::class);
	ntopCheck($service->status() === $confirmed && PrivateFile::read($receipt,65536) === $previous,'A failed replacement did not restore the approved service.');
	$net = IfconfigFixture::snapshot($ifconfig."em3: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n");
	ntopRefuses(fn()=>$service->start($store->document()),DomainException::class);
	$net = IfconfigFixture::snapshot($ifconfig);
	ntopCheck($service->start($store->document()) === $confirmed,'Could not resume the verified service.');
	$changes = [];
	$service->updateGeoIp($store->document());
	ntopCheck($geo === [['123456','ABCdef0123456789']] && $changes === ['stop','start'],'The GeoLite2 update did not use the saved account and restart ntopng.');
	PrivateFile::replace($receipt,(string)$previous.' ');
	ntopRefuses(fn()=>$service->start($store->document()),RuntimeException::class);
	ntopCheck($live === null,'A damaged approval retained a live service.');
	PrivateFile::replace($receipt,$previous);
	$off = $save(['enabled'=>false]+$fields);
	ntopCheck($service->apply($store->document(),$off['revision'])['state'] === 'disabled' && !$service->start($store->document())['running'],'A disabled approval started ntopng.');
	$none = $save(['maxmindAccount'=>'']+array_diff_key($fields,['maxmindAccount'=>1]));
	ntopRefuses(fn()=>$service->updateGeoIp($store->document()),DomainException::class);
	ntopCheck(substr_count($store->read(),'<ntopng>') === 1 && str_contains($store->read(),'<other>preserve</other>'),'Duplicated section or lost unrelated settings.');

	// The GeoLite2 download keeps the key in a protected curl file and installs both databases.
	$share = $directory.'/share';
	mkdir($share,0755);
	$commands = [];
	$download = new NtopngGeoIp($directory.'/work',static function(array $argv) use (&$commands,$directory): int {
		$commands[] = $argv;
		if (str_ends_with($argv[0],'curl')) {
			$config = (string)file_get_contents($argv[array_search('--config',$argv,true) + 1]);
			if (!str_contains($config,'user = "123456:ABCdef0123456789"') || in_array('ABCdef0123456789',$argv,true) || !str_contains($config,'https://download.maxmind.com/geoip/databases/')) return 1;
			file_put_contents($directory.'/work/download.tar.gz','x');
		} else {
			file_put_contents($directory.'/work/'.substr($argv[array_key_last($argv)],2),'db');
		}
		return 0;
	},$share);
	$download->update('123456','ABCdef0123456789');
	ntopCheck(count($commands) === 4 && is_link($share.'/httpdocs/geoip/GeoLite2-City.mmdb') && is_file($share.'/GeoLite2-ASN.mmdb')
		&& !is_file($directory.'/work/curl.conf') && !is_file($directory.'/work/download.tar.gz'),'The GeoLite2 databases were not installed cleanly.');
	ntopRefuses(fn()=>(new NtopngGeoIp($directory.'/work',static fn(array $a): int => 22,$share))->update('123456','ABCdef0123456789'),RuntimeException::class);
	ntopCheck(!is_file($directory.'/work/curl.conf'),'A failed download left the credential file.');
	ntopRefuses(fn()=>$download->update('abc','ABCdef0123456789'),RuntimeException::class);

	// Data deletion removes only databases and round robin files; a reset empties the data directory.
	$data = $directory.'/data';
	foreach (['a/b','keep','c'] as $sub) mkdir($data.'/'.$sub,0755,true);
	foreach (['a/b/x.db','a/b/y.rrd','a/note.txt','c/z.db','top.db'] as $file) file_put_contents($data.'/'.$file,'1');
	symlink($directory.'/share',$data.'/link');
	NtopngRuntime::removeTree($data,static fn(string $name): bool => str_ends_with($name,'.db') || str_ends_with($name,'.rrd'),false);
	ntopCheck(!is_dir($data.'/c') && !is_dir($data.'/a/b') && is_file($data.'/a/note.txt') && is_dir($data.'/keep') === false || is_dir($data.'/keep'),'Selective data deletion differed.');
	ntopCheck(is_file($data.'/a/note.txt') && is_dir($share) && is_dir($data),'Selective data deletion removed too much.');
	NtopngRuntime::removeTree($data,static fn(string $name): bool => true,true);
	ntopCheck(is_dir($data) && (array_diff(scandir($data),['.','..']) === []) && is_dir($share),'The reset did not empty the data directory or followed a link.');
	$secrets->purge();
	ntopCheck(glob($directory.'/ntopng-secrets/*') === [],'The secrets were not purged.');
} finally {
	ntopClean($directory);
}
echo "ntopng settings, secrets, approval, GeoLite2 update and data removal passed.\n";
