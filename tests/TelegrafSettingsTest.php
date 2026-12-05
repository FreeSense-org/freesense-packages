<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Packages\Telegraf\{Settings,TelegrafConfiguration,TelegrafCredentials,TelegrafPolicy};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require __DIR__.'/fixtures/RawGateFixture.php';
// The native service classes behind Settings::runtime() load on FreeBSD (the portable path never reaches them).
spl_autoload_register(static function (string $name): void {
	$ns = 'FreeSense\\Packages\\Telegraf\\';
	$file = dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-Telegraf/files/usr/local/FreeSense/lib/Packages/Telegraf/' . substr($name, strlen($ns)) . '.php';
	if (str_starts_with($name, $ns) && is_file($file)) {
		require $file;
	}
});
$prefix = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-Telegraf/files/usr/local';
foreach (['Raw','TelegrafPolicy','TelegrafCredentials','TelegrafConfiguration','Settings'] as $class) require "$prefix/FreeSense/lib/Packages/Telegraf/$class.php";

function monitorCheck(bool $condition, string $message): void {
	if (!$condition) throw new LogicException($message);
}
function monitorRefuses(callable $call, string $type, ?string $field = null): void {
	try { $call(); }
	catch (Throwable $error) {
		if (!$error instanceof $type || ($field !== null && !($error instanceof InvalidField && $error->field === $field))) throw $error;
		return;
	}
	throw new LogicException('Accepted an invalid monitoring configuration.');
}

$dir = sys_get_temp_dir().'/freesense-telegraf-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$registration = PackageRegistration::installed($prefix)['telegraf'];
	$command = $registration->commands['package.telegraf.save'];
	monitorCheck($command['fields']['password']['sensitive'] === true,'The password must be a write-only form input.');
	foreach ([
		['page-services-telegraf','packages.telegraf:read','',true,false],
		['page-services-telegraf','packages.telegraf:write','',true,true],
		['page-services-telegraf','packages.telegraf:write','<readonly/>',true,false],
		['page-services-telegraf','packages.softflowd:write','',false,false],
		['page-services-softflowd','packages.telegraf:write','',false,false],
	] as [$grant,$scope,$flags,$readable,$writable]) {
		$token = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$doc = new DOMDocument();
		$doc->loadXML('<freesense><system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>'.$grant.'</priv></user></system>'
			.'<restapi><enable/><apitoken><id>000000000001</id><username>operator</username><scopes>'.$scope.'</scopes><hash>'
			.hash('sha256',$token).'</hash>'.$flags.'</apitoken></restapi></freesense>');
		$user = ApiIdentity::authenticate($doc,'Bearer fsk_000000000001_'.$token,time());
		monitorCheck($user !== null && $registration->allowed($user) === $readable && $registration->allowed($user,true) === $writable,'Incorrect Telegraf grant or scope.');
	}
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>edge</hostname><domain>example.test</domain></system>'
		.'<installedpackages><other>keep</other></installedpackages></freesense>');
	// The raw configuration is saved and rendered by a holder of the advanced grant only (TelegrafRawGateTest covers the gate itself).
	$gate = new FreeSense\Http\Packages\RawGate('page-services-telegraf-advanced',$dir.'/trust/raw-trust.json');
	$page = (new Settings($store,$gate))->forIdentity(rgIdentity(['page-services-telegraf','page-services-telegraf-advanced']));
	$vault = new TelegrafCredentials($store);
	$read = fn(): array => Settings::snapshot($store->document());
	$save = fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save',$fields+['revision'=>$read()['revision']],$doc));
	$first = $read();
	monitorCheck(!$first['enabled'] && $first['interval'] === 10 && $first['output'] === 'influxdb' && $first['host'] === ''
		&& !$first['hasPassword'],'Unexpected fresh install defaults.');
	$graphite = ['enabled'=>true,'interval'=>1,'shortHostname'=>true,'netstat'=>true,'output'=>'graphite','host'=>'2001:0db8::1','port'=>2003];
	$graph = $save($graphite);
	monitorCheck($graph['host'] === '2001:db8::1' && $graph['prefix'] === 'monitor' && $graph['timeout'] === 2 && $graph['transport'] === 'tcp',
		'Incorrect Graphite output or defaults.');
	$approved = TelegrafPolicy::fromDocument($store->document());
	monitorCheck(TelegrafPolicy::fromRecord($approved->record())->record() === $approved->record() && $approved->record()['hostname'] === 'edge',
		'Approved Graphite settings were not reproducible.');
	monitorRefuses(fn()=>$save(['revision'=>$first['revision']]+$graphite),DomainException::class);
	foreach ([['interval'=>0],['interval'=>3601],['enabled'=>1],['port'=>65536],['host'=>'user@collector.test'],['host'=>'2001:db8::1/64'],
		['output'=>'elasticsearch'],['database'=>'hidden'],['prefix'=>"bad\nprefix"],['timeout'=>61]] as $bad) {
		monitorRefuses(fn()=>$save($bad+$graphite),InvalidField::class);
	}
	monitorRefuses(fn()=>$save(['telegraf_raw_config'=>'arbitrary']+$graphite),InvalidArgumentException::class);
	$store->update(fn(string $xml): string => str_replace('<hostname>edge</hostname>','<hostname>router</hostname>',$xml));
	monitorRefuses(fn()=>$approved->requireHostname($store->document()),DomainException::class);
	monitorRefuses(fn()=>$save(['revision'=>$graph['revision']]+$graphite),DomainException::class);
	monitorCheck($save(['interval'=>3600,'timeout'=>60,'netstat'=>false]+$graphite)['timeout'] === 60,'Maximum supported interval/timeout failed.');
	$https = ['enabled'=>true,'interval'=>10,'shortHostname'=>false,'netstat'=>false,'output'=>'influxdb','host'=>'Metrics.Example.Test.',
		'port'=>8443,'transport'=>'https','database'=>'metrics','username'=>'monitor'];
	$password = bin2hex(random_bytes(18)).'$"\\#';
	monitorRefuses(fn()=>$save($https),InvalidField::class,'password');
	foreach ([['transport'=>'http'],['password'=>str_repeat('a',129)],['password'=>"bad\npassword"],['username'=>''],
		['username'=>'wrong:principal'],['database'=>'bad/name']] as $bad) {
		monitorRefuses(fn()=>$save($bad+['password'=>$password]+$https),InvalidField::class);
	}
	monitorCheck(!is_dir("$dir/telegraf-credentials"),'A rejected form allocated a credential.');
	$auth = $save(['password'=>$password]+$https);
	$original = TelegrafPolicy::fromDocument($store->document());
	$ref = $original->record()['credential'];
	$public = json_encode([$auth,$page->values()],JSON_THROW_ON_ERROR);
	monitorCheck($auth['hasPassword'] && !str_contains($public,$password) && !str_contains($public,$ref)
		&& !str_contains($store->read(),$password) && $vault->password($original) === $password,'Collector secret was exposed or altered.');
	monitorCheck($save(['host'=>'metrics.example.test','interval'=>3]+$https)['hasPassword'],'Equivalent DNS hostname must preserve the credential.');
	foreach ([['host'=>'other.example.test'],['port'=>443],['database'=>'different'],['username'=>'replacement']] as $changed) {
		monitorRefuses(fn()=>$save($changed+$https),InvalidField::class,'password');
		$forged = array_replace($original->record(),$changed);
		monitorRefuses(fn()=>$vault->password(TelegrafPolicy::fromRecord($forged)),RuntimeException::class);
	}
	monitorRefuses(fn()=>TelegrafPolicy::fromRecord(['password'=>$password]+$original->record()),InvalidArgumentException::class);
	monitorRefuses(fn()=>TelegrafPolicy::fromRecord(array_replace($original->record(),['credential'=>'../../config'])),InvalidField::class);
	$newPassword = bin2hex(random_bytes(64));
	$rotated = $save(['password'=>$newPassword,'host'=>'second.example.test']+$https);
	$fresh = TelegrafPolicy::fromDocument($store->document());
	monitorCheck($rotated['revision'] !== $auth['revision'] && $fresh->record()['credential'] !== $ref
		&& $vault->password($original) === $password && $vault->password($fresh) === $newPassword,'An approved password was overwritten or sent to another recipient.');
	$path = "$dir/telegraf-credentials/$ref.json";
	clearstatcache();
	monitorCheck((fileperms(dirname($path)) & 0777) === 0700 && (fileperms($path) & 0777) === 0600,'Password storage permissions are too broad.');
	chmod($path,0644);
	monitorRefuses(fn()=>$vault->password($original),RuntimeException::class);
	chmod($path,0600);
	unset($https['username']);
	$publicOnly = $save(['transport'=>'http']+$https);
	monitorCheck(!$publicOnly['hasPassword'] && $publicOnly['username'] === ''
		&& TelegrafPolicy::fromDocument($store->document())->record()['credential'] === '','Clearing credentials did not remove the reference.');
	// Elasticsearch output, HAProxy and ping inputs, certificate verification and the raw configuration.
	$search = ['enabled'=>true,'interval'=>20,'shortHostname'=>false,'netstat'=>true,'output'=>'elasticsearch','host'=>'ES.Example.Test','port'=>9200,
		'elasticsearchTransport'=>'https','insecureSkipVerify'=>true,'haproxy'=>true,'haproxyPort'=>2300,'ping'=>true,'pingHosts'=>['192.0.2.9','Gw.Example.Test'],
		'rawConfig'=>"[[inputs.kernel]]
	# raw
"];
	$found = $save($search);
	monitorCheck($found['output'] === 'elasticsearch' && $found['transport'] === 'https' && $found['host'] === 'es.example.test' && $found['database'] === ''
		&& $found['pingHosts'] === ['192.0.2.9','gw.example.test'] && $found['haproxyPort'] === 2300 && $found['insecureSkipVerify'] === true
		&& !$found['hasPassword'],'Elasticsearch settings were not kept.');
	$searchPolicy = TelegrafPolicy::fromDocument($store->document());
	monitorCheck(TelegrafPolicy::fromRecord($searchPolicy->record())->record() === $searchPolicy->record(),'Approved Elasticsearch settings were not reproducible.');
	$rendered = (new TelegrafConfiguration($vault,$gate))->render($searchPolicy);
	foreach (['[[outputs.elasticsearch]]','urls = ["https://es.example.test:9200"]','insecure_skip_verify = true','[[inputs.haproxy]]',
		'servers = ["http://127.0.0.1:2300/haproxy/haproxy_stats.php?haproxystats=1"]','[[inputs.ping]]','urls = ["192.0.2.9", "gw.example.test"]','deadline = 0',
		'[[inputs.netstat]]',"# Additional Raw Options
[[inputs.kernel]]
	# raw
"] as $part) {
		monitorCheck(str_contains($rendered,$part),"The Telegraf configuration lacks $part.");
	}
	monitorCheck(TelegrafConfiguration::inputs($searchPolicy) === ['cpu','disk','diskio','mem','net','processes','swap','system','haproxy','netstat','ping']
		&& (new TelegrafConfiguration($vault,$gate))->writer($searchPolicy) === null,'Unexpected inputs or an Influx writer for Elasticsearch.');
	foreach ([['elasticsearchTransport'=>'http','insecureSkipVerify'=>true],['output'=>'graphite','insecureSkipVerify'=>true],['elasticsearchTransport'=>'ftp'],
		['haproxyPort'=>0],['pingHosts'=>[]],['pingHosts'=>['a','b','c','d','e']],['pingHosts'=>['192.0.2.9','192.0.2.9']],['pingHosts'=>['bad host']],
		['rawConfig'=>"bad "],['rawConfig'=>str_repeat('x',16385)],['ping'=>false,'haproxy'=>false,'haproxyPort'=>2300]] as $bad) {
		monitorRefuses(fn()=>$save($bad+$search),InvalidField::class);
	}
	monitorRefuses(fn()=>$save(['elasticsearchTransport'=>null]+$search),InvalidField::class);
	$plainInflux = $save(['ping'=>false,'haproxy'=>false,'output'=>'influxdb','transport'=>'http','database'=>'t','insecureSkipVerify'=>false]+array_diff_key($search,['haproxyPort'=>1,'pingHosts'=>1,'rawConfig'=>1,'elasticsearchTransport'=>1,'insecureSkipVerify'=>1,'ping'=>1,'haproxy'=>1]));
	monitorCheck($plainInflux['haproxyPort'] === 2200 && $plainInflux['rawConfig'] === '' && !str_contains(
		(new TelegrafConfiguration($vault,$gate))->render(TelegrafPolicy::fromDocument($store->document()),str_repeat('a',32)),'Raw'),'Disabled monitors or an empty raw configuration left a trace.');
	$save(['enabled'=>false]+$graphite);
	monitorCheck(str_contains($store->read(),'<other>keep</other>'),'Package save affected unrelated configuration.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
	rmdir($dir);
}
echo "Telegraf export settings, scopes, destination-bound private credentials, hostname binding and revision handling passed.\n";
