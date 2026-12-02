<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\{OverlayDevice,OverlayPlan};
require $argv[1].'/src/usr/local/FreeSense/autoload.php';
[$unused,$system,$dir,$op] = $argv;
if ($op === 'keys') {
	$gen = static fn()=>base64_encode(sodium_crypto_box_secretkey(sodium_crypto_box_keypair()));
	PrivateFile::replace($dir.'/keys.json', json_encode([$gen(),$gen(),$gen()], JSON_THROW_ON_ERROR));
	exit;
}
[$ctl,$node,$other] = json_decode(PrivateFile::read($dir.'/keys.json',512),true,flags:JSON_THROW_ON_ERROR);
$pub = static fn($key)=>base64_encode(sodium_crypto_scalarmult_base(base64_decode($key,true)));
$nodeMode = $op === 'node' || $op === 'stop-node';
$device = new OverlayDevice($nodeMode ? OverlayPlan::NODE : OverlayPlan::CONTROLLER, stateDirectory:$dir.($nodeMode ? '/client' : '/controller'));
if (str_starts_with($op,'stop-')) { $device->stop(); exit; }
if ($nodeMode) {
	$plan = OverlayPlan::node(['local_private_key'=>$node,'membership'=>['overlay'=>'fd11:2233:4455:6677::10',
		'allowed_ip'=>'fd11:2233:4455:6677::1/128','controller_key'=>$pub($ctl),'endpoint'=>'192.0.2.1:51830']]);
} else {
	$peers = [['host'=>16,'public'=>$pub($node)]];
	if ($op === 'extra') $peers[] = ['host'=>17,'public'=>$pub($other)];
	$plan = OverlayPlan::controller(['identity'=>['prefix'=>'fd11223344556677','private'=>$ctl,'public'=>$pub($ctl)],'nodes'=>$peers],51830);
}
$device->apply($plan);
