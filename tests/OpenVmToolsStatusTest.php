<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\FormError;
use FreeSense\Packages\OpenVmTools\Status;
use FreeSense\System\CommandOutput;

require dirname(__DIR__,2).'/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__).'/emulators/FreeSense-pkg-Open-VM-Tools/files/usr/local/FreeSense/lib/Packages/OpenVmTools/Status.php';

$running = true;
$calls = [];
$status = new Status(static function (array $argv, int $cap) use (&$running,&$calls): CommandOutput {
	$calls[] = $argv;
	$action = end($argv);
	if ($argv === ['/usr/bin/timeout','-s','KILL','2','/usr/local/bin/vmware-checkvm'] || $action === 'enabled') {
		return new CommandOutput(0,'');
	}
	if ($action === 'onestatus') return new CommandOutput($running ? 0 : 1,'');
	if ($cap !== 1024 || $argv !== ['/usr/bin/timeout','-f','-s','KILL','15','/usr/local/etc/rc.d/vmware-guestd',$action]) {
		throw new LogicException('Unexpected VMware service command.');
	}
	$running = $action !== 'stop';
	return new CommandOutput(0,'');
});
$document = new DOMDocument();
$initial = $status->values();
try {
	$status->execute('stop',['revision'=>str_repeat('0',64)],$document);
	throw new LogicException('Stale VMware service state was accepted.');
} catch (FormError $error) {
	if ($error->status !== 409 || !$running) throw $error;
}
$stopped = $status->execute('stop',['revision'=>$initial['revision']],$document);
$started = $status->execute('start',['revision'=>$stopped['revision']],$document);
$restarted = $status->execute('restart',['revision'=>$started['revision']],$document);
if ($stopped['state'] !== 'stopped' || $restarted['state'] !== 'running' || count(array_filter($calls,
	static fn(array $argv): bool => ($argv[1] ?? '') === '-f')) !== 3) {
	throw new LogicException('Unexpected VMware lifecycle result.');
}
if ($status->serviceState() !== 'running') {
	throw new LogicException('Status > Services lost the VMware daemon state.');
}
echo "VMware service state, stale refusal and three fixed native actions passed.\n";
