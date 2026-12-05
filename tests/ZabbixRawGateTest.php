<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The raw fields of the Zabbix Agent (user parameters) and Zabbix Proxy (advanced parameters) pages behind the shared RawGate.
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\{IdentityAwarePackagePage,PackageRefused,PackageRegistration,RawGate};
use FreeSense\Packages\ZabbixAgent\{AgentConfiguration,AgentPolicy,Raw as AgentRaw,Settings as AgentSettings};
use FreeSense\Packages\ZabbixProxy\{ProxyConfiguration,ProxyPolicy,Raw as ProxyRaw,Settings as ProxySettings};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require __DIR__.'/fixtures/RawGateFixture.php';
$root = dirname(__DIR__).'/net-mgmt';
foreach (['ZabbixAgent'=>['AgentPolicy','Settings','Raw','AgentConfiguration','AgentMaterial'],'ZabbixProxy'=>['ProxyPolicy','Settings','Raw','ProxyConfiguration','ProxyMaterial']] as $package=>$classes) {
	$kind = strtolower(substr($package,6));
	foreach ($classes as $class) require "$root/FreeSense-pkg-zabbix-$kind/files/usr/local/FreeSense/lib/Packages/$package/$class.php";
}

const BASE = ['page-system-restapi-keys'];
$scratch = rgScratch();
try {
	$interfaces = '<interfaces><wan><enable/><if>em0</if><ipaddr>198.51.100.1</ipaddr></wan><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr></lan></interfaces>';
	$cases = [
		'agent'=>['page-services-zabbix-agent','userParameters',[['key'=>'users','command'=>'who | wc -l']],[['key'=>'disk','command'=>'df -k /']],
			['enabled'=>true,'servers'=>['192.0.2.2'],'hostname'=>'edge','bindings'=>[['role'=>'lan','address'=>'192.0.2.1']],'listenPort'=>10050,'timeout'=>3,'startAgents'=>2],
			AgentSettings::class,AgentRaw::class,AgentPolicy::class,fn(AgentPolicy $p): string => AgentConfiguration::render($p),'UserParameter=users,who | wc -l'],
		'proxy'=>['page-services-zabbix-proxy','advancedParams',"StartPollers=10",'CacheSize=16M',
			['enabled'=>true,'servers'=>['192.0.2.2'],'hostname'=>'edge','bindings'=>[['role'=>'lan','address'=>'192.0.2.1']],'listenPort'=>10053,'proxyMode'=>'active',
				'configFrequency'=>600,'trapperTimeout'=>60,'startTrappers'=>8,'startSnmpTrapper'=>false],
			ProxySettings::class,ProxyRaw::class,ProxyPolicy::class,fn(ProxyPolicy $p): string => ProxyConfiguration::render($p),'StartPollers=10'],
	];
	foreach ($cases as $kind=>[$pageGrant,$field,$content,$other,$fields,$settingsClass,$rawClass,$policyClass,$render,$needle]) {
		$grant = $pageGrant.'-advanced';
		rgCheck($rawClass::GRANT === $grant && $rawClass::FIELDS === [$field],"$kind: the grant is the page grant plus -advanced");
		$registration = PackageRegistration::installed($root.'/FreeSense-pkg-zabbix-'.$kind.'/files/usr/local')['zabbix-'.$kind];
		rgCheck($registration->rawFields === [$field] && $registration->rawGrant() === $grant,"$kind: the registration declares the raw field");
		rgCheck(isset($registration->commands['package.zabbix-'.$kind.'.confirmAdvanced']),"$kind: confirmAdvanced is registered");
		$directory = "$scratch/$kind";
		mkdir($directory);
		$store = new ConfigurationStore($directory);
		$store->save('<freesense format="2.0">'.$interfaces.'<installedpackages><other>keep</other></installedpackages></freesense>');
		$trust = "$directory/trust/raw-trust.json";
		$gate = $rawClass::gate($trust);
		$base = new $settingsClass($store,$gate);
		rgCheck($base instanceof IdentityAwarePackagePage,"$kind: the page is identity aware");
		$read = fn(): array => $settingsClass::snapshot($store->document());
		$run = fn(?\FreeSense\Auth\ApiIdentity $who, string $operation, array $input): array => $store->editDocument(
			fn(DOMDocument $doc): array => ($who === null ? $base : $base->forIdentity($who))->execute($operation,$input+['revision'=>$read()['revision']],$doc));
		$save = fn(?\FreeSense\Auth\ApiIdentity $who, array $input): array => $run($who,'save',$input+$fields);
		$view = fn(?\FreeSense\Auth\ApiIdentity $who): array => ($who === null ? $base : $base->forIdentity($who))->values();
		$stored = fn(): mixed => $settingsClass::snapshot($store->document())[$field];
		$empty = $field === 'userParameters' ? [] : '';
		$ordinary = rgIdentity([...BASE,$pageGrant],'ordinary');
		$pageAll = rgIdentity([...BASE,'page-all',$pageGrant],'pageall');
		$readonly = rgIdentity([...BASE,$pageGrant,$grant],'ro',true);
		$holder = rgIdentity([...BASE,$pageGrant,$grant],'holder');
		$effective = fn(): string => $render($policyClass::fromDocument($store->document())->trusting($gate));
		$default = fn(): string => $render($policyClass::fromDocument($store->document()));

		// Without the grant a save never stores raw content.
		foreach ([$ordinary,$pageAll,null,$readonly] as $who) {
			$save($who,[$field=>$content]);
			rgCheck($stored() === $empty,"$kind: a caller without the grant stored raw content");
		}
		$advanced = $view($ordinary)['advanced'];
		rgCheck($advanced['held'] === false && $advanced['present'] === false && $advanced['confirmed'] === true && $advanced['fields'] === [$field],"$kind: the page reports the gate");
		rgCheck($view($holder)['advanced']['held'] === true && $view($pageAll)['advanced']['held'] === false && $view(null)['advanced']['held'] === false,"$kind: the gate is held only by the grant");

		// confirmAdvanced: refused without the grant, also with nothing to confirm.
		foreach ([$ordinary,$pageAll,null,$readonly] as $who) {
			rgRefuse(fn() => $run($who,'confirmAdvanced',[]),PackageRefused::class,"$kind: confirmAdvanced without the grant");
		}
		rgCheck(!is_file($trust),"$kind: nothing was confirmed");

		// A holder stores content; it is trusted and rendered.
		$save($holder,[$field=>$content]);
		rgCheck($stored() === $content && $gate->trusted($rawClass::items($policyClass::fromDocument($store->document())->settings)) && $gate->confirmedBy() === 'holder',"$kind: a holder could not store content");
		rgCheck(str_contains($effective(),$needle),"$kind: confirmed content is not rendered");
		rgCheck(!str_contains($default(),$needle) && !str_contains($default(),$field === 'userParameters' ? 'UserParameter=' : 'StartPollers'),"$kind: the renderer emits raw content by default");
		rgCheck($view($holder)['advanced']['confirmed'] === true && $view($holder)['issues'] === [],"$kind: confirmed content reports no issue");

		// Without the grant a save keeps the stored value and the confirmation (the content did not change).
		$save($ordinary,[$field=>$other,...($kind === 'agent' ? ['timeout'=>5] : ['trapperTimeout'=>90])]);
		rgCheck($stored() === $content && str_contains($effective(),$needle),"$kind: an ordinary save changed or lost the confirmed content");
		$save($ordinary,[]);
		rgCheck($stored() === $content,"$kind: an ordinary save without the field dropped the content");

		// Import, restore or replica: content in the configuration but no trust record here.
		unlink($trust);
		rgCheck($stored() === $content && !str_contains($effective(),$needle),"$kind: unconfirmed content was rendered");
		$status = $view($holder);
		rgCheck($status['advanced']['present'] === true && $status['advanced']['confirmed'] === false && count($status['issues']) === 1,"$kind: waiting content is reported");
		// A holder's unrelated save does not confirm waiting content.
		$save($holder,[$field=>$content,...($kind === 'agent' ? ['timeout'=>6] : ['trapperTimeout'=>91])]);
		rgCheck(!str_contains($effective(),$needle) && !is_file($trust),"$kind: a holder's unrelated save confirmed waiting content");
		// Only a holder confirms it.
		foreach ([$ordinary,$pageAll,null,$readonly] as $who) {
			rgRefuse(fn() => $run($who,'confirmAdvanced',[]),PackageRefused::class,"$kind: confirm without the grant");
		}
		$receipt = $run($holder,'confirmAdvanced',[]);
		rgCheck($receipt['confirmed'] === true && str_contains($effective(),$needle) && $view($holder)['issues'] === [],"$kind: a holder could not confirm");

		// A forged or stale record confirms nothing.
		file_put_contents($trust,json_encode(['digest'=>RawGate::digest(['forged=1']),'by'=>'holder','at'=>1]));
		rgCheck(!str_contains($effective(),$needle),"$kind: a forged record confirmed content");
		file_put_contents($trust,'{broken');
		rgCheck(!str_contains($effective(),$needle),"$kind: a damaged record confirmed content");
		$run($holder,'confirmAdvanced',[]);
		$save($holder,[$field=>$other]);
		rgCheck($stored() === $other && str_contains($effective(),$kind === 'agent' ? 'UserParameter=disk,df -k /' : 'CacheSize=16M') && !str_contains($effective(),$needle),"$kind: a holder's change is not confirmed");
		// A removal by an ordinary caller is allowed only through content removal by a holder; an ordinary save cannot remove it.
		$save($ordinary,[$field=>$empty]);
		rgCheck($stored() === $other,"$kind: an ordinary save removed the content");
		$save($holder,[$field=>$empty]);
		rgCheck($stored() === $empty && $gate->trusted([]),"$kind: a holder could not remove the content");

		// Defence in depth stays for a holder.
		$bad = $kind === 'agent' ? [$field=>[['key'=>'bad key','command'=>'id']]] : [$field=>'User=root'];
		rgRefuse(fn() => $save($holder,$bad),InvalidField::class,"$kind: a holder bypassed the content check");
		if ($kind === 'proxy') {
			foreach (['Include=/etc/rc.conf','LoadModule=x.so','DBName=/etc/passwd','TLSConnect=unencrypted'] as $forbidden) {
				rgRefuse(fn() => $save($holder,[$field=>$forbidden]),InvalidField::class,"proxy: the deny-list accepted $forbidden");
			}
		}
	}
	echo "Zabbix raw fields: grant, carry, confirm, default-deny rendering, import and holder rules passed.\n";
} finally {
	rgClean($scratch);
}
