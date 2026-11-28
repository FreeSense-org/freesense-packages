<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
if ($argc !== 2) exit(64);
$root=$argv[1];
$pcap=file_get_contents($root.'/outside6.pcap',length:4194305);
if (!is_string($pcap) || strlen($pcap)<24 || strlen($pcap)>4194304 || str_contains($pcap,'FS12-')) throw new RuntimeException('Invalid WAN capture or cleartext payload.');
$order=match(substr($pcap,0,4)) { "\xd4\xc3\xb2\xa1"=>'V', "\xa1\xb2\xc3\xd4"=>'N', default=>throw new RuntimeException('Invalid capture magic.') };
if (unpack($order,$pcap,20)[1]!==1) throw new RuntimeException('Expected Ethernet.');
$counts=[];
for ($ofs=24;$ofs<strlen($pcap);) {
	if (strlen($pcap)-$ofs<16) throw new RuntimeException('Incomplete record.');
	$size=unpack($order,$pcap,$ofs+8)[1]; $frame=substr($pcap,$ofs+16,$size); $ofs+=16+$size;
	if ($size<66 || strlen($frame)!==$size || substr($frame,12,2)!=="\x86\xdd" || ord($frame[20])!==17) throw new RuntimeException('Unexpected wire protocol.');
	$p=unpack('ns/nd',$frame,54);
	$direction=match([$p['s'],$p['d']]) { [51821,51820]=>'in',[51820,51821]=>'out', default=>throw new RuntimeException('Unexpected service port.') };
	$type=unpack('V',$frame,62)[1];
	if (!in_array($type,[1,2,3,4],true)) throw new RuntimeException('Unexpected WireGuard message.');
	$counts[$direction][$type]=($counts[$direction][$type]??0)+1;
}
if (!isset($counts['in'][1],$counts['out'][2],$counts['in'][4],$counts['out'][4])) throw new RuntimeException('Missing handshake or encrypted bidirectional traffic.');
$read=static fn(string $f):array=>json_decode(file_get_contents("$root/$f.json"),true,flags:JSON_THROW_ON_ERROR);
if (file_exists($root.'/site-routes.json')) {
	$rows=$read('site-routes')['routes'];
	foreach (['10.201.0.0/24'=>'10.80.0.2','fd12:71::/64'=>'fd12:40::2'] as $site=>$next) {
		if (!array_any($rows,static fn(array $r):bool=>$r['destination']===$site && $r['gateway']===$next && $r['role']==='opt1'
			&& $r['device']==='tun_wg0')) throw new RuntimeException('Invalid site ownership.');
	}
	$seen=$read('site-restart')['peers'][0];
	if (count($seen['allowed'])!==4 || $seen['lastHandshake']<1) throw new RuntimeException('Site restart lacked an authenticated dual-stack peer.');
	echo json_encode(['encrypted_ipv6_messages'=>$counts,'site_networks'=>2],JSON_THROW_ON_ERROR),"\n";
	exit;
}
$a=$read('dual-handshake')['peers'][0];$b=$read('dual-retry')['peers'][0];$c=$read('ipv6-restart')['peers'][0];
if ($a['lastHandshake']<1 || $b['lastHandshake']!==$a['lastHandshake'] || $a['fingerprint']!==$c['fingerprint']
	|| $a['endpoint']!=='[2001:db8:2::1]:51821' || $c['allowed']!==['fd12:40::2/128']) throw new RuntimeException('Native IPv6 peer status disagrees with accepted traffic.');
echo json_encode(['encrypted_ipv6_messages'=>$counts,'stable_identity'=>true],JSON_THROW_ON_ERROR),"\n";
