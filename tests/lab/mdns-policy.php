<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise the installed package provider in the test router's private filesystem. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Packages\MdnsBridge\Settings;

require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cf/conf/freesense');
if ($argc === 5 && $argv[1] === 'setup') {
	$xml = '<freesense format="2.0"><interfaces>';
	$addresses = ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1', 'opt2' => '203.0.113.1'];
	foreach (array_combine(array_keys($addresses), array_slice($argv, 2)) as $role => $device) {
		if (!InterfaceBinding::validDevice($device)) {
			throw new RuntimeException('Invalid test interface.');
		}
		$xml .= "<$role><enable/><if>$device</if><ipaddr>{$addresses[$role]}</ipaddr><subnet>24</subnet></$role>";
	}
	$store->save($xml . '</interfaces></freesense>');
	exit(0);
}
if ($argc === 2 && in_array($argv[1], ['set-opt-gateway', 'unset-opt-gateway'], true)) {
	$store->editDocument(static function (DOMDocument $doc) use ($argv): void {
		$opt = (new DOMXPath($doc))->query('/freesense/interfaces/opt1')->item(0);
		if ($argv[1] === 'set-opt-gateway') {
			$opt->appendChild($doc->createElement('upstream4', '198.51.100.254'));
		} else {
			$opt->getElementsByTagName('upstream4')->item(0)->remove();
		}
	});
	exit(0);
}
if ($argc === 2 && $argv[1] === 'stale') {
	$page = new Settings($store);
	try {
		$store->editDocument(fn (DOMDocument $doc): array => $page->execute('apply', ['revision' => str_repeat('0', 64)], $doc));
	} catch (DomainException) {
		exit(0);
	}
	throw new RuntimeException('The provider accepted a stale apply revision.');
}
if ($argc !== 3 || $argv[1] !== 'save' || !in_array($argv[2], ['ipv4', 'ipv6', 'both'], true)) {
	exit(64);
}
$page = new Settings($store);
$fields = ['revision' => $page->values()['revision'], 'enabled' => true, 'roles' => ['lan', 'opt1'],
	'family' => $argv[2], 'filterMode' => 'allow', 'filters' => ['_ipp']];
$store->editDocument(fn (DOMDocument $doc): array => $page->execute('save', $fields, $doc));
