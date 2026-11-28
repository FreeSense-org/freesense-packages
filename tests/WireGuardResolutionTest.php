<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Dns\LocalAddressLookup;
use FreeSense\Packages\WireGuard\EndpointResolution;
use FreeSense\Packages\WireGuard\TunnelCatalog;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$base = dirname(__DIR__) . '/net/FreeSense-pkg-WireGuard/files/usr/local/FreeSense/lib/Packages/WireGuard/';
foreach (['TunnelAddresses','TunnelCatalog','EndpointResolution'] as $type) require $base.$type.'.php';
function checkDns(bool $pass): void { if (!$pass) throw new RuntimeException('Unexpected hostname resolution behavior at '
	.debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS,1)[0]['line']); }
function packet(string $rows, string $rcode='NOERROR', string $type='A'): string {
	return ";; ->>HEADER<<- opcode: QUERY, rcode: $rcode, id: 123\n;; flags: qr rd ra ; QUERY: 1\n;; QUESTION SECTION:\n;; branch.example. IN $type\n\n;; ANSWER SECTION:\n$rows\n\n;; AUTHORITY SECTION:\nbranch.example. 180 IN $type 203.0.113.9\n";
}
$model = TunnelCatalog::decode(['tunnel'=>['enabled'=>true,'description'=>'Test','role'=>'opt1','listenPort'=>51820,'address'=>'10.8.0.1/24',
	'id'=>str_repeat('1',32),'keyRef'=>str_repeat('2',32),'publicKey'=>base64_encode(str_repeat('a',32))],'peers'=>[]]);
foreach ([1,0,300] as $interval) {
	$model->setInterval($interval);
	checkDns($model->data() === TunnelCatalog::decode($model->data())->data());
}
foreach (['Branch.Example.','host','fd00::1','198.51.100.3'] as $value) checkDns(TextFormat::RoutedEndpoint->accepts($value));
foreach (['240.0.0.1','123.456.1.2','fe80::2%lo0','host..','http://branch/','branch:23',str_repeat('a',64).'.test'] as $value) checkDns(
	!TextFormat::RoutedEndpoint->accepts($value));
$rows = "BRANCH.example. 90 IN CNAME leaf.example.\nleaf.example. 90 IN A 198.51.100.4\nunrelated.example. 90 IN A 127.0.0.1";
checkDns(LocalAddressLookup::addresses(packet($rows), 'branch.example', 'A') === ['198.51.100.4']);
checkDns(LocalAddressLookup::addresses(packet('','NXDOMAIN'), 'branch.example', 'A') === []);
checkDns(LocalAddressLookup::addresses(packet('','SERVFAIL'), 'branch.example', 'A') === null);
checkDns(LocalAddressLookup::addresses(packet("branch.example. 45 IN CNAME branch.example."), 'branch.example','A') === null);
checkDns(LocalAddressLookup::addresses(packet("branch.example. 60 IN AAAA FD00::2",'NOERROR','AAAA'), 'branch.example','AAAA') === ['fd00::2']);
checkDns(LocalAddressLookup::addresses(packet($rows),'different.example','A') === null);
$tunnel = ['id'=>'t','publicKey'=>'tunnel-key','role'=>'opt1','listenPort'=>51820];
$peer = ['id'=>'a','description'=>'West','endpoint'=>'branch.example','endpointPort'=>51821,'publicKey'=>'a-key'];
$fixed = array_replace($peer,['id'=>'b','endpoint'=>'198.51.100.2','publicKey'=>'b-key']);
$run = static fn(array $ip,array $old=[],bool $allowed=true,?array $first=null) =>
	EndpointResolution::plan($tunnel, [$fixed, $first ?? $peer], ['branch.example'=>$ip], $old,
		static fn(array $peer,string $ip): bool => $allowed && $ip !== '192.0.2.1',12345);
$live = $run([4=>['198.51.100.4'],6=>['fd00::2']]);
checkDns($live->peers[0] === $fixed && $live->observations['a']['address'] === '198.51.100.4');
$lost = $run([4=>null,6=>[]],$live->observations);
checkDns($lost->peers === $live->peers && $lost->observations['a']['state'] === 'Retained after lookup failure');
$drift = $run([4=>['192.0.2.1'],6=>null],$lost->observations);
checkDns($drift->peers === [$fixed] && $drift->observations['a']['state'] === 'Outside approved policy');
checkDns($run([4=>null,6=>null],$lost->observations,false)->peers === [$fixed]);
checkDns($run([4=>null,6=>null],$lost->observations,true,array_replace($peer,['endpointPort'=>51822]))->peers === [$fixed]);
checkDns($run([4=>[],6=>['fd00::2']],$lost->observations)->observations['a']['state'] === 'Address changed');
checkDns($run([4=>[],6=>[]],$lost->observations)->peers === [$fixed]);
checkDns(array_keys(EndpointResolution::publicRows($lost->observations)[0]) === ['description','name','address','answers','state','checkedAt']);
$timer = ['revision'=>'x','interval'=>300,'checkedAt'=>100];
checkDns(!EndpointResolution::due(null,'x',500) && !EndpointResolution::due($timer,'y',500)
	&& !EndpointResolution::due($timer,'x',399) && EndpointResolution::due($timer,'x',400)
	&& !EndpointResolution::due(array_replace($timer,['interval'=>0]),'x',1000));
echo "WireGuard DNS scoped selection, response provenance, transient retention, policy withdrawal and timer passed.\n";
