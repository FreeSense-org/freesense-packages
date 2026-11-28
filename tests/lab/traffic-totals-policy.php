<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Packages\TrafficTotals\Database;
use FreeSense\Packages\TrafficTotals\Settings;

require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
$op = $argv[1] ?? '';
if ($op === 'setup' && $argc === 4 && InterfaceBinding::validDevice($argv[2]) && InterfaceBinding::validDevice($argv[3])) {
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>' . $argv[2] . '</if><descr>Uplink</descr></wan>'
		. '<lan><enable/><if>' . $argv[3] . '</if><descr>Office</descr></lan></interfaces></freesense>');
	exit;
}
$page = new Settings($store);
$values = Settings::snapshot($store->document());
if ($op === 'show') {
	echo json_encode($page->values(), JSON_THROW_ON_ERROR) . "\n"; exit;
}
if ($op === 'known') {
	echo (new Database($values['generation']))->run(Database::QUERY, ['--dbiflist', '1']); exit;
}
if (in_array($op, ['unbind','rebind'], true)) {
	$store->editDocument(static function (DOMDocument $doc) use ($op): void {
		$role = (new DOMXPath($doc))->query('/freesense/interfaces/lan')->item(0);
		if ($op === 'unbind') {
			$role->appendChild($doc->createElement('disabled'));
		} else {
			$role->getElementsByTagName('disabled')->item(0)->remove();
		}
	});
	exit;
}
if ($op === 'reset') {
	$store->editDocument(fn(DOMDocument $doc): array => $page->execute('reset', ['revision' => $values['revision'], 'confirmation' => 'RESET'], $doc));
	exit;
}
if (!in_array($op, ['enable','disable','billing'], true)) {
	exit(64);
}
$fields = array_intersect_key($values, array_flip(['revision','enabled','period','roles','graph','inverse','cumulative','startDay']));
$fields['enabled'] = $op !== 'disable';
if ($op === 'billing') {
	$fields['startDay'] = 7;
}
$store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $fields, $doc));
