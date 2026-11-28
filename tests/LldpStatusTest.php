<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Lldp\{LldpService,Status};
use FreeSense\System\CommandOutput;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__).'/net-mgmt/FreeSense-pkg-lldpd/files/usr/local/FreeSense/lib/Packages/Lldp';
foreach (['LldpService','Status'] as $class) require "$lib/$class.php";

$observation = ['running'=>false,'revision'=>null,'state'=>'disabled'];
$loseApproval = false;
$calls = [];
$status = new Status(static function (array $argv, int $cap) use (&$calls,&$observation,&$loseApproval): CommandOutput {
	$calls[] = $argv;
	$kind = $argv[8];
	if ($cap !== 65536 || $argv !== ['/usr/bin/timeout','-s','KILL','2','/usr/local/sbin/lldpcli',
		'-u',LldpService::SOCKET,'show',$kind,'detail']) throw new LogicException('Unexpected LLDP command.');
	if ($loseApproval) $observation['revision'] = null;
	return new CommandOutput(0,"\x1b".$kind." <b>literal</b>\n");
},static function () use (&$observation): array {
	if ($observation['running'] && $observation['revision'] === null) throw new RuntimeException('Unowned generation.');
	return $observation;
});
if ($status->values()['state'] !== 'disabled' || $calls) throw new LogicException('Queried a disabled owner.');
$observation = ['running'=>true,'revision'=>str_repeat('a',64),'state'=>'running'];
if ($status->values() !== ['state'=>'running','chassis'=>'chassis <b>literal</b>',
	'neighbors'=>'neighbors <b>literal</b>'] || count($calls) !== 2) throw new LogicException('Incorrect owned status.');
$loseApproval = true;
if ($status->values() !== ['state'=>'unavailable','chassis'=>'','neighbors'=>''] || count($calls) !== 4) {
	throw new LogicException('Returned results after losing service approval.');
}
if ($status->values()['state'] !== 'unavailable' || count($calls) !== 4) throw new LogicException('Queried an unowned service.');
echo "LLDP status accepts the confirmed owner only and uses two bounded socket queries.\n";
