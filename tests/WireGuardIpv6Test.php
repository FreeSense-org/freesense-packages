<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\IpLiteral;
use FreeSense\Packages\WireGuard\Settings;
use FreeSense\Packages\WireGuard\TunnelAddresses;
use FreeSense\Packages\WireGuard\TunnelCatalog;
use FreeSense\Packages\WireGuard\TunnelPaths;
use FreeSense\Packages\WireGuard\TunnelPermits;
use FreeSense\Packages\WireGuard\TunnelTopology;
use FreeSense\Packages\WireGuard\WireGuardPeerPlan;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require_once dirname(__DIR__, 2) . '/freesense/tests/FakeNetworkFacts.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-WireGuard/files/usr/local/FreeSense/lib/Packages/WireGuard/';
foreach (['IdentityStore','TunnelAddresses','TunnelCatalog','TunnelTopology','Settings','WireGuardDevice','WireGuardPeerPlan','TunnelPermits',
	'TunnelPaths'] as $class) require_once $lib . $class . '.php';

function verify6(bool $result, string $message): void {
	if (!$result) throw new RuntimeException($message);
}
function refuse6(callable $f, string $type, ?string $field = null): void {
	try { $f(); } catch (Throwable $error) {
		verify6($error instanceof $type && ($field === null || $error instanceof InvalidField && $error->field === $field),
			'Unexpected refusal ' . get_class($error) . ' ' . $error->getMessage());
		return;
	}
	throw new RuntimeException('Expected refusal.');
}
function doc6(): DOMDocument {
	$doc = new DOMDocument();
	$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
		.'<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan><wan><enable/><if>em1</if>'
		.'<ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6>'
		.'<upstream6>fe80::ff</upstream6></wan><opt1><enable/><if>tun_wg0</if></opt1></interfaces><routing6><enable/></routing6><firewall/></freesense>');
	return $doc;
}
function addRule6(DOMDocument $doc, string $role, string $source, string $target, int $port, string $protocol, ?DOMNode $before = null): DOMElement {
	$rule = $doc->createElement('rule');
	$fields = ['id'=>bin2hex(random_bytes(16)), 'enabled'=>'true','action'=>'pass', 'interface'=>$role,
		'family'=>str_contains($source,':') ? 'inet6' : 'inet', 'protocol'=>$protocol, 'source'=>$source, 'destination'=>$target, 'destination_port'=>(string)$port];
	foreach ($fields as $k=>$v) $rule->setAttribute($k,$v);
	$doc->getElementsByTagName('firewall')->item(0)->insertBefore($rule,$before);
	return $rule;
}

$tunnel = ['enabled'=>true,'description'=>'Family test','role'=>'opt1','listenPort'=>51820,'address'=>'10.8.0.1/24',
	'additionalAddress'=>'FD12:0040::1/64','id'=>str_repeat('1',32),'keyRef'=>str_repeat('2',32),'publicKey'=>base64_encode(str_repeat('a',32))];
$peer = ['description'=>'Branch','publicKey'=>base64_encode(str_repeat('b',32)),'endpoint'=>'2001:0DB8:2:0:0::2','endpointPort'=>51821,
	'allowedIps'=>['10.8.0.2/32','FD12:0040::2/128'],'keepalive'=>25,'id'=>str_repeat('3',32)];
$model = static fn(array $t, array $p): TunnelCatalog => TunnelCatalog::decode(['tunnel'=>$t,'peers'=>$p]);
$both = $model($tunnel,[$peer]);
$prefixes = TunnelAddresses::prefixes($both->tunnel);
verify6($prefixes === [4=>'10.8.0.1/24',6=>'fd12:40::1/64'] && $both->peers[$peer['id']]['allowedIps'] === ['10.8.0.2/32','fd12:40::2/128']
	&& $both->peers[$peer['id']]['endpoint'] === '2001:db8:2::2', 'Canonical IPv6 values and dual-stack data failed.');
$single = $tunnel; unset($single['additionalAddress']); $single['address'] = 'fd12:40::1/64';
$only6 = $model($single,[array_replace($peer,['allowedIps'=>['fd12:40::3/128'],'endpoint'=>'198.51.100.2'])]);
verify6(TunnelAddresses::prefixes($only6->tunnel) === [6=>'fd12:40::1/64'], 'IPv6 tunnel over IPv4 was lost.');
foreach (['fe80::2/128','ff02::fb/128','::1/128','fd12:40::2/64'] as $bad) {
	verify6(!TextFormat::RoutedHostPrefix->accepts($bad), 'Invalid IPv6 selector admitted.');
}
foreach (['fd12:40::1/128','fd12:40::/128','fd12:41::1/128'] as $bad) {
	refuse6(fn()=> $model($tunnel,[array_replace($peer,['allowedIps'=>[$bad]])]),InvalidField::class,'allowedIps');
}
refuse6(fn()=> $model($tunnel,[array_replace($peer,['allowedIps'=>['fd12:40::2/128','fd12:0040:0:0:0:0:0:2/128']])]),InvalidField::class,'allowedIps');
refuse6(fn()=> $model(array_replace($tunnel,['additionalAddress'=>'192.0.2.9/24']),[$peer]),InvalidField::class,'additionalAddress');
refuse6(fn()=> $model($tunnel,[array_replace($peer,['endpoint'=>'fd12:0040::2'])]),InvalidField::class,'endpoint');
$doc = doc6();
$topology = TunnelTopology::fromDocument($doc); $topology->requireTunnel($both);
verify6($topology->routing6->scopedGateway() === 'fe80::ff%em1','IPv6 gateway did not retain the assigned WAN scope.');
refuse6(fn()=> $topology->requireTunnel($model(array_replace($single,['address'=>'2001:db8:1::a/64']),[])),InvalidField::class,'address');
$untag = clone $doc; $untag->documentElement->removeChild($untag->getElementsByTagName('routing6')->item(0));
refuse6(fn()=> TunnelTopology::fromDocument($untag)->requireTunnel($both),InvalidField::class,'address');

$args = WireGuardPeerPlan::forPeers([], $both->publicData()['peers'], [], [])->arguments;
verify6(in_array('[2001:db8:2::2]:51821',$args,true) && in_array('10.8.0.2/32,fd12:40::2/128',$args,true),'Native endpoint or allowed hosts are incorrect.');
verify6(TunnelAddresses::ready(['inet'=>[['address'=>'10.8.0.1','prefix'=>24]],
	'inet6'=>[['address'=>'fe80::1','prefix'=>64,'scope'=>'link','flags'=>[]], ['address'=>'fd12:40::1','prefix'=>64,'scope'=>'ula','flags'=>[]]]],
		$prefixes), 'Ready dual-stack device refused.');
verify6(!TunnelAddresses::ready(['inet6'=>[['address'=>'fd12:40::1','prefix'=>64,'scope'=>'ula','flags'=>['tentative']]]], [6=>$prefixes[6]]),'Tentative IPv6 address accepted.');
$net = IpLiteral::parse($prefixes[6]);
TunnelPaths::requireFreePrefix($net,[['destination'=>'fe80::','prefix'=>64,'interface'=>'em1'], ['destination'=>'::','prefix'=>0,'interface'=>'em1'],
	['destination'=>'fd12:40::1','prefix'=>128,'interface'=>'lo0'], ['destination'=>'fd12:40::','prefix'=>64,'interface'=>'tun_wg0']],['fd12:40::1']);
refuse6(fn()=> TunnelPaths::requireFreePrefix($net,[['destination'=>'fd12:40::4','prefix'=>128,'interface'=>'em3']],[]),ActivationConflict::class);
$routes = new FakeNetworkFacts();
$routes->routes['inet'] = [['destination'=>'0.0.0.0','prefix'=>0,'gateway'=>'192.0.2.1','flags'=>['U','G','S'],'interface'=>'em0'],
	['destination'=>'198.51.100.0','prefix'=>24,'gateway'=>'link#2','flags'=>['U'],'interface'=>'em1'],
	['destination'=>'198.51.100.77','prefix'=>32,'gateway'=>'','flags'=>['U','H','B'],'interface'=>'em1']];
$routes->routes['inet6'] = [['destination'=>'::','prefix'=>0,'gateway'=>'2001:db8:2::1','flags'=>['U','G'],'interface'=>'em1']];
TunnelPaths::requireRoute('198.51.100.9','em1',$routes);
TunnelPaths::requireRoute('203.0.113.9','em0',$routes);
TunnelPaths::requireRoute('2001:db8:9::9','em1',$routes);
refuse6(fn()=>TunnelPaths::requireRoute('198.51.100.9','em0',$routes),ActivationConflict::class);
refuse6(fn()=>TunnelPaths::requireRoute('198.51.100.77','em1',$routes),ActivationConflict::class);
$routes->fail = true;
refuse6(fn()=>TunnelPaths::requireRoute('198.51.100.9','em1',$routes),ActivationConflict::class);
$wan = addRule6($doc,'wan','2001:db8:2::2','2001:db8:2::1',51820,'udp');
addRule6($doc,'opt1','10.8.0.2','192.0.2.2',30088,'tcp/udp');
$lan6 = addRule6($doc,'opt1','fd12:40::2','2001:db8:1::2',30088,'tcp/udp');
$devices = []; foreach (['em0'=>['192.0.2.1','2001:db8:1::1'],'em1'=>['198.51.100.1','2001:db8:2::1']] as $name=>[$a,$b]) {
	$devices[$name] = ['inet'=>[['address'=>$a,'prefix'=>24]],'inet6'=>[['address'=>$b,'prefix'=>64,'flags'=>[]]]];
}
$permit = static fn($doc,$devices) => (new TunnelPermits(SavedCandidate::fromDocument($doc,true)))->require($doc,$both->tunnel,$both->peers,$devices);
$permit($doc,$devices);
$tentative = $devices; $tentative['em1']['inet6'][0]['flags']=['tentative'];
refuse6(fn()=> $permit($doc,$tentative),ActivationConflict::class);
$shadow = addRule6($doc,'wan','2001:db8:2::2','2001:db8:2::1',51820,'udp',$wan); $shadow->setAttribute('action','block');
refuse6(fn()=> $permit($doc,$devices),ActivationConflict::class);
$shadow->parentNode->removeChild($shadow);
$lan6->parentNode->removeChild($lan6);
refuse6(fn()=> $permit($doc,$devices),ActivationConflict::class);
$sites = ['10.201.0.0/24','fd12:71::/64'];
$withSites = $model($tunnel, [array_replace($peer, ['allowedIps'=>[...$peer['allowedIps'], ...$sites]])]);
verify6(TunnelAddresses::sites($withSites->peers) === [$sites[0]=>['10.8.0.2'], $sites[1]=>['fd12:40::2']], 'A site changed its eligible peer gateway.');
foreach (['0.0.0.0/0', '::/0', '10.201.0.1/24', 'fd12:71::f/64', 'fe80::/64', '224.0.0.0/4', '10.7.1.9'] as $bad) {
	verify6(!TextFormat::RoutedPeerPrefix->accepts($bad), 'Unsafe routed site prefix admitted.');
}
foreach ([[$sites[0]], [...$peer['allowedIps'],'10.8.0.128/25'], [...$peer['allowedIps'],'2001:db8:2::/64'],
	[...$peer['allowedIps'],...$sites,'fd12:71:0:0:1::/80']] as $values) {
	refuse6(fn()=> $model($tunnel,[array_replace($peer,['allowedIps'=>$values])]),InvalidField::class,'allowedIps');
}
$second = array_replace($peer,['id'=>str_repeat('4',32),'publicKey'=>base64_encode(str_repeat('c',32)),
	'enabled'=>false,'allowedIps'=>['10.8.0.3/32','10.201.0.0/25']]);
refuse6(fn()=> $model($tunnel,[array_replace($peer,['allowedIps'=>[...$peer['allowedIps'],...$sites]]), $second]),InvalidField::class,'allowedIps');
refuse6(fn()=> $topology->requireTunnel($model($tunnel,[array_replace($peer,['allowedIps'=>[...$peer['allowedIps'],'192.0.2.0/24']])])),
	InvalidField::class,'allowedIps');
$fw = clone $doc;
addRule6($fw,'opt1','fd12:40::2','2001:db8:1::2',30088,'tcp/udp');
$checkSite = static fn() => (new TunnelPermits(SavedCandidate::fromDocument($fw,true)))->require($fw,$withSites->tunnel,$withSites->peers,$devices);
refuse6($checkSite,ActivationConflict::class);
$site4 = addRule6($fw,'opt1',$sites[0],'192.0.2.2',30088,'udp');
$wrong = addRule6($fw,'opt1','fd12:71::','2001:db8:1::2',30088,'udp');
refuse6($checkSite,ActivationConflict::class);
$wrong->setAttribute('source',$sites[1]);
$checkSite();
$partial = addRule6($fw,'opt1','10.201.0.128/25','192.0.2.2',30088,'udp',$site4);
$partial->setAttribute('action','block');
refuse6($checkSite,ActivationConflict::class);
$partial->parentNode->removeChild($partial);
$site4->setAttribute('source','any'); refuse6($checkSite,ActivationConflict::class);
$site4->setAttribute('source',$sites[0]); $site4->setAttribute('tagged','Trusted'); refuse6($checkSite,ActivationConflict::class);
echo "Dual-stack routed sites, same-peer gateways, disjoint assignments and confirmed site-specific service grants passed.\n";
$mobile = array_diff_key($peer, ['endpoint'=>true, 'endpointPort'=>true]) + ['dynamic'=>true];
$mobileCatalog = $model($tunnel, [$mobile]); $topology->requireTunnel($mobileCatalog);
refuse6(fn()=> $model($tunnel,[$peer + ['dynamic'=>true]]), InvalidField::class, 'endpoint');
refuse6(fn()=> $model($tunnel,[array_diff_key($mobile, ['dynamic'=>true])]), InvalidField::class, 'endpoint');
verify6($model($tunnel,[$peer + ['dynamic'=>false]])->data() === $both->data(), 'Unchanged fixed peer acquired a new persisted shape.');
$mobileRows = $mobileCatalog->publicData()['peers'];
$mobilePlan = WireGuardPeerPlan::forPeers([], $mobileRows, [], []);
verify6(!in_array('endpoint',$mobilePlan->arguments,true), 'Dynamic install wrote an unsolicited destination.');
$key = $mobile['publicKey'];
$learned = [$key=>['endpoint'=>'198.51.100.8:41823','allowed'=>$mobileRows[0]['allowedIps'],'keepalive'=>25]];
verify6(WireGuardPeerPlan::forPeers($learned,$mobileRows,[],$mobilePlan->keyVersions)->arguments === [], 'Reapply cleared an authenticated, learned endpoint.');
$stale = TunnelPaths::staleLearned($mobileRows, [['publicKey'=>$key]+$learned[$key]], [4=>['198.51.100.32/27']], 'em1');
verify6($stale === [$key=>true] && array_slice(WireGuardPeerPlan::forPeers($learned,$mobileRows,[],$mobilePlan->keyVersions,$stale)->arguments,0,3) === ['peer',$key,'remove'],
	'A revoked source survived a narrower listener approval.');
$changed = WireGuardPeerPlan::forPeers($learned,$mobileRows,[],[$key=>hash('sha256','/dev/null')]);
verify6(array_slice($changed->arguments,0,3) === ['peer',$key,'remove'] && !in_array('endpoint',$changed->arguments,true),'Fixed-to-dynamic retained the old destination.');
$mobileDoc = clone $doc;
addRule6($mobileDoc,'opt1','fd12:40::2','2001:db8:1::2',30088,'tcp/udp');
$mobileWan = $mobileDoc->getElementsByTagName('rule')->item(0);
$mobileWan->setAttribute('source_port','51821');
$accept = static fn()=> (new TunnelPermits(SavedCandidate::fromDocument($mobileDoc,true)))->require($mobileDoc, $mobileCatalog->tunnel, $mobileRows,$devices);
refuse6($accept,ActivationConflict::class);
$mobileWan->removeAttribute('source_port');
$mobileWan->setAttribute('source','2001:db8:2::/64');
verify6($accept() === [6=>['2001:db8:2::/64']], 'A scoped IPv6 listener did not qualify for a roaming peer.');
$mobileWan->setAttribute('destination','any'); refuse6($accept,ActivationConflict::class);
$mobileWan->setAttribute('destination','2001:db8:2::1'); $mobileWan->setAttribute('tagged','Trusted');
refuse6($accept,ActivationConflict::class); $mobileWan->removeAttribute('tagged');
$block = addRule6($mobileDoc,'wan','2001:db8:2::1','2001:db8:2::1',51820,'udp',$mobileWan); $block->setAttribute('action','block');
refuse6($accept,ActivationConflict::class);
$mobileDoc->getElementsByTagName('firewall')->item(0)->removeChild($block);
$mobileWan->setAttribute('source','198.51.100.0/24'); $mobileWan->setAttribute('destination','198.51.100.1'); $mobileWan->setAttribute('family','inet');
$alias = \FreeSense\Firewall\Aliases\AliasCatalog::Ports;
$alias->put($mobileDoc,$alias->draft($mobileDoc)['revision'],'TunnelPort',['51819:51821']);
$redirect = ['id'=>str_repeat('7',32),'enabled'=>true,'protocol'=>'udp','source'=>'198.51.100.4','public_port_alias'=>'TunnelPort','target'=>'192.0.2.8','target_port'=>8800];
\FreeSense\Firewall\Nat\PortForwards::replace($mobileDoc,\FreeSense\Firewall\Nat\PortForwards::draft($mobileDoc)['revision'],[$redirect]);
refuse6($accept,ActivationConflict::class);
$redirect['source']='203.0.113.2';
\FreeSense\Firewall\Nat\PortForwards::replace($mobileDoc,\FreeSense\Firewall\Nat\PortForwards::draft($mobileDoc)['revision'],[$redirect]);
verify6($accept() === [4=>['198.51.100.0/24']],'An independent UDP translation displaced a roaming listener.');
echo "Dynamic endpoint validation, native peer transition, learned state retention and explicit roaming listener permission passed.\n";
echo "WireGuard dual-stack addresses, fixed IPv6 endpoints, native route ownership, explicit permits and scoped gateway checks passed.\n";
