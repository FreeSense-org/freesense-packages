<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Packages\MdnsBridge\BridgePolicy;
use FreeSense\Packages\MdnsBridge\Settings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2) . '/freesense/src/usr/local/FreeSense/autoload.php';
$lib = dirname(__DIR__) . '/net/FreeSense-pkg-mDNS-Bridge/files/usr/local/FreeSense/lib/Packages/MdnsBridge';
require_once "$lib/BridgePolicy.php";
require_once "$lib/Settings.php";

function checkBridge(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function rejectsBridge(string $type, Closure $operation, ?string $field = null): void {
	try {
		$operation();
	} catch (Throwable $error) {
		if ($error instanceof $type && ($field === null || ($error instanceof InvalidField && $error->field === $field))) {
			return;
		}
		throw $error;
	}
	throw new RuntimeException('An invalid mDNS edit succeeded.');
}

$dir = sys_get_temp_dir() . '/freesense-mdns-settings-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$links = '<interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if></lan>'
		. '<opt1><enable/><if>em2</if></opt1><opt2><disabled/><if>em3</if></opt2></interfaces>';
	$avahi = '<avahi><config><enable>on</enable></config></avahi>';
	$store->update(static fn(): string => '<freesense format="2.0">' . $links . '<installedpackages>' . $avahi
		. '<other>keep</other></installedpackages></freesense>');
	$page = new Settings($store);
	$current = $page->values();
	$editable = static function (array $record): array {
		unset($record['availableRoles']);
		return $record;
	};
	$save = static fn(array $fields): array => $store->editDocument(fn(DOMDocument $doc): array => $page->execute('save', $editable($fields), $doc));
	checkBridge(!$current['enabled'] && $current['roles'] === [] && $current['availableRoles'] === ['lan', 'opt1']
		&& $current['filters'] === [] && $current['filterMode'] === 'none', 'Default must keep the bridge off and scope choices.');
	$fields = ['enabled' => true, 'family' => 'ipv4', 'roles' => ['opt1', 'lan'], 'filterMode' => 'allow', 'filters' => ['_ipp', 'Office-Printer._ipp']] + $current;
	foreach ([
		['roles', ['wan', 'lan']], ['roles', ['opt2', 'lan']], ['roles', ['lan', 'lan']], ['roles', ['lan']],
		['roles', array_fill(0, 9, 'lan')], ['filterMode', 'none'], ['family', 'all'], ['filters', []],
		['filters', ['_ipp', '_ipp']], ['filters', ['_ipp, _ssh']], ['filters', array_map(fn(int $i): string => "_p$i", range(1, 33))],
	] as [$key, $invalid]) {
		rejectsBridge(InvalidField::class, fn() => $save([$key => $invalid] + $fields), $key === 'filterMode' ? 'filters' : $key);
		checkBridge($page->values() === $current, 'A rejected edit changed bridge settings.');
	}
	$saved = $save($fields);
	checkBridge($saved === $page->values() && $saved['roles'] === ['opt1', 'lan'] && $saved['filters'] === ['_ipp', 'Office-Printer._ipp']
		&& str_contains($store->read(), '<other>keep</other>') && $saved === $save($saved), 'Bridge settings failed to round-trip.');
	rejectsBridge(DomainException::class, fn() => $save($current));
	$store->update(static fn(string $xml): string => str_replace('<if>em2</if>', '<if>em4</if>', $xml));
	rejectsBridge(DomainException::class, fn() => $save($saved));
	$store->update(static fn(string $xml): string => str_replace('<enable>on</enable>', '<enable>on</enable><reflection>on</reflection>', $xml));
	$conflict = $page->values();
	rejectsBridge(InvalidField::class, fn() => $save($conflict), 'enabled');
	$disabled = $save(['enabled' => false] + $conflict);
	checkBridge(!$disabled['enabled'] && $disabled['filters'] === $fields['filters'], 'Avahi reflection prevented disable.');
	$policy = BridgePolicy::fromFields(['enabled' => true, 'roles' => ['lan','opt1'], 'family' => 'both', 'filterMode' => 'deny',
		'filters' => array_map(fn(int $i): string => "_p$i", range(1, 32))]);
	$policy->requireConfiguration(ConfigurationDocument::parse('<freesense format="2.0">' . $links . '</freesense>'));
	rejectsBridge(InvalidField::class, fn() => $policy->requireConfiguration($store->document()), 'enabled');
	$store->update(static fn(string $xml): string => str_replace('</roles>', '<device>em0</device></roles>', $xml));
	rejectsBridge(InvalidArgumentException::class, $page->values(...));
	echo "mDNS settings verified explicit role order and bounds, scoped revisions, case-sensitive filters, Avahi coexistence, conflicts and malformed saved XML.\n";
} finally {
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
