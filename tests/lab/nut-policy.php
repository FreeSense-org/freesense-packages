<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Nut\Settings;
require '/usr/local/FreeSense/autoload.php';
$store=new ConfigurationStore('/cf/conf/freesense');$store->initialize();$settings=new Settings($store);
$mode=$argv[1]??'';
if ($mode==='diagnose-stop' || $mode==='diagnose-apply') {
	try {
		$service=new \FreeSense\Packages\Nut\UpsService();
		if ($mode==='diagnose-stop') { $service->stop(); } else { $settings->reconcile($service); }
	} catch (Throwable $e) {
		for (; $e; $e=$e->getPrevious()) { fwrite(STDERR,$e->getMessage()."\n"); }
		foreach (glob('/var/run/freesense-ups/*/child.pid') as $p) {
			fwrite(STDERR,basename(dirname($p)).' '.trim(file_get_contents($p))."\n");
		}
	}
	exit;
}
if (!in_array($mode,['dummy','disabled','remote_nut'],true)) { exit(64); }
$extra=$mode==='remote_nut' ? ['host'=>'127.0.0.1','port'=>3494,'username'=>'test','password'=>bin2hex(random_bytes(20))] : [];
$store->editDocument(fn($doc)=>$settings->execute('save',['revision'=>$settings->values()['revision'],'name'=>'demo','mode'=>$mode,
	'shutdown'=>'monitor','alerts'=>true]+$extra,$doc));
