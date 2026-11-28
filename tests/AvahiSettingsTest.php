<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\MdnsConfiguration;
use FreeSense\Packages\Avahi\AvahiPolicy;
use FreeSense\Packages\Avahi\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-Avahi/files/usr/local/FreeSense/lib/Packages/Avahi';
require "$lib/AvahiPolicy.php";
require "$lib/Settings.php";

function checkAvahi(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function refusesAvahi(Closure $run, string $error, ?string $field = null): void {
	try {
		$run();
	} catch (Throwable $caught) {
		if ($caught instanceof $error && ($field === null || ($caught instanceof InvalidField && $caught->field === $field))) {
			return;
		}
		throw $caught;
	}
	throw new RuntimeException('An invalid Avahi setting was accepted.');
}
$dir = sys_get_temp_dir() . '/freesense-avahi-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if></lan>'
		. '<opt1><enable/><if>em2</if></opt1><opt2><enable/><if>em3</if></opt2></interfaces><installedpackages><other>keep</other></installedpackages></freesense>');
	$page = new Settings($store);
	$save = static function (array $values) use ($store, $page): array {
		unset($values['roleDevices'], $values['availableRoles'], $values['approvedDevices']);
		return $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $values, $doc));
	};
	$first = $page->values();
	checkAvahi(!$first['enabled'] && $first['roles'] === ['lan'] && $first['availableRoles'] === ['lan', 'opt1', 'opt2'], 'Default Avahi choices.');
	$fields = ['enabled' => true, 'reflection' => true, 'action' => 'deny', 'roles' => ['opt2'], 'filters' => ['_ipp._tcp.local'],
		'hostname' => 'Printer', 'domain' => 'lab.local', 'publishing' => true, 'publish_addresses' => true] + $first;
	foreach ([
		['roles' => ['wan']], ['roles' => ['opt3']], ['roles' => ['opt2','opt2']],
		['action' => 'allow', 'roles' => ['lan']], ['disable_ipv4' => true, 'disable_ipv6' => true],
		['filters' => ['_ipp,ALL']], ['filters' => array_fill(0, 100, '_ipp')],
		['hostname' => str_repeat('a', 63), 'domain' => implode('.', array_fill(0, 4, str_repeat('d', 50)))], ['hostname' => 'bad.name'],
			['hostname' => "host\n"], ['domain' => 'bad..local'], ['carp' => 'vip'],
	] as $bad) {
		refusesAvahi(fn() => $save($bad + $fields), InvalidField::class);
		checkAvahi($first === $page->values(), 'Failed settings changed the store.');
	}
	$nearLimit = [str_repeat('a', 59), str_repeat('b', 59), str_repeat('c', 59), str_repeat('d', 59)];
	checkAvahi(strlen(implode(',', $nearLimit)) === 239, 'Native limit fixture bytes.');
	$atLimit = $save(['filters' => $nearLimit] + $fields);
	$nearLimit[3] .= 'e';
	refusesAvahi(fn() => $save(['filters' => $nearLimit] + $atLimit), InvalidField::class, 'filters');
	$fields['revision'] = $atLimit['revision'];
	$saved = $save($fields);
	$policy = AvahiPolicy::fromDocument($store->document());
	$policy->requireBindings($store->document());
	checkAvahi($saved === $page->values() && $saved === $save($saved) && $policy->bindings === ['lan' => 'em1', 'opt1' => 'em2']
		&& str_contains($store->read(), '<other>keep</other>') && MdnsConfiguration::avahiReflects($store->document()), 'Settings did not round-trip.');
	foreach (['allow-interfaces=em1,em2', 'disable-publishing=no', 'publish-addresses=yes', 'enable-reflector=yes',
		'host-name=Printer', 'domain-name=lab.local', 'reflect-filters=_ipp._tcp.local'] as $line) {
		checkAvahi(in_array($line, explode("\n", $policy->configuration()), true), "Missing $line");
	}
	refusesAvahi(fn() => $save($first), DomainException::class);
	$store->update(fn(string $xml): string => str_replace('</interfaces>', '<opt3><enable/><if>em4</if></opt3></interfaces>', $xml));
	refusesAvahi(fn() => $policy->requireBindings($store->document()), InvalidField::class, 'roles');
	$review = $page->values();
	refusesAvahi(fn() => $save($saved), DomainException::class);
	$saved = $save(['action' => 'allow', 'roles' => ['lan','opt1']] + $review);
	$store->update(fn(string $xml): string => str_replace('</installedpackages>', '<mdnsbridge><enabled>yes</enabled></mdnsbridge></installedpackages>', $xml));
	refusesAvahi(fn() => $save($page->values()), InvalidField::class, 'reflection');
	$responder = $save(['reflection' => false, 'publishing' => false, 'disable_ipv6' => true] + $page->values());
	$active = AvahiPolicy::fromDocument($store->document());
	checkAvahi($active->family() === 'ipv4' && !$responder['reflection'] && str_contains($active->configuration(), "publish-addresses=no\n")
		&& !str_contains($active->configuration(), 'reflect-filters=') && !MdnsConfiguration::avahiReflects($store->document()), 'Responder coexistence or publishing suppression.');
	$store->update(fn(string $xml): string => str_replace('<if>em1</if>', '<if>em8</if>', $xml));
	refusesAvahi(fn() => $active->requireBindings($store->document()), InvalidField::class, 'roles');
	$off = $save(['enabled' => false] + $page->values());
	checkAvahi(!$off['enabled'] && $off['approvedDevices'] === [], 'Withdrawn links prevented shutdown.');
	echo "Avahi stored and validated allow/deny bindings, families, filter and publishing settings, conflict, stale edits and service withdrawal.\n";
} finally {
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
