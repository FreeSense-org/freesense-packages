<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\Avahi\AvahiPolicy;
use FreeSense\Packages\Avahi\Settings;
use FreeSense\Packages\MdnsBridge\Settings as Bridge;
require '/usr/local/FreeSense/autoload.php';
if ($argc !== 2) {
	exit(64);
}
$store = new ConfigurationStore('/cf/conf/freesense');
if (in_array($argv[1], ['bridge-on', 'bridge-off'], true)) {
	$page = new Bridge($store);
	$fields = $page->values(); unset($fields['availableRoles']);
	$fields = ['enabled' => $argv[1] === 'bridge-on', 'roles' => ['lan','opt1'], 'family' => 'ipv4'] + $fields;
} else {
	$page = new Settings($store);
	$fields = $page->values();
	unset($fields['roleDevices'], $fields['availableRoles'], $fields['approvedDevices']);
	if ($argv[1] === 'show') {
		echo AvahiPolicy::fromDocument($store->document())->configuration();
		exit;
	}
	$fields = ['enabled' => true, 'hostname' => 'lab-avahi', 'action' => 'allow', 'roles' => ['lan','opt1'],
		'reflection' => false, 'filters' => [], 'disable_ipv4' => false, 'disable_ipv6' => false, 'publishing' => false, 'publish_addresses' => false] + $fields;
	$fields = match ($argv[1]) {
		'responder' => ['publishing' => true, 'publish_addresses' => true] + $fields,
		'reflect' => ['reflection' => true] + $fields,
		'filtered' => ['action' => 'deny', 'roles' => ['opt2'], 'reflection' => true,
			'filters' => [str_repeat('a', 63), str_repeat('b', 63), str_repeat('c', 63), str_repeat('d', 31), '_ipp._tcp.local']] + $fields,
		'ipv4' => ['reflection' => true, 'disable_ipv6' => true] + $fields,
		'ipv6' => ['reflection' => true, 'disable_ipv4' => true] + $fields,
		'off' => ['enabled' => false] + $fields,
		default => throw new InvalidArgumentException('Unknown test mode.')
	};
}
$store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $fields, $doc));
