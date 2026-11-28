<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Packages\Andwatch\CaptureOptions;
use FreeSense\Packages\Andwatch\MonitorPolicy;
use FreeSense\Packages\Andwatch\Settings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Validation\InvalidField;

require __DIR__ . '/../../freesense/src/usr/local/FreeSense/autoload.php';
$prefix = __DIR__ . '/../net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local';
require $prefix . '/FreeSense/lib/Packages/Andwatch/CaptureOptions.php';
require $prefix . '/FreeSense/lib/Packages/Andwatch/MonitorPolicy.php';
require $prefix . '/FreeSense/lib/Packages/Andwatch/Settings.php';

function expect(bool $passed, string $case): void {
	if (!$passed) {
		throw new RuntimeException($case);
	}
}

$defaults = CaptureOptions::defaults();
expect(!$defaults->notifications && $defaults->retentionDays === 30, 'Default record settings differ.');
expect($defaults->expression() === 'not net 169.254.0.0/16 and not net fe80::/10 and not net fc00::/7', 'Default filter differs.');
expect(CaptureOptions::fromFields(true, 90, 'none', 'arp')->expression() === null, 'Inactive filter must be ignored.');
expect(CaptureOptions::fromFields(false, 5, 'link-local', '')->expression() === 'not net 169.254.0.0/16 and not net fe80::/10', 'Link-local filter differs.');
expect(CaptureOptions::fromFields(true, 60, 'custom', ' arp or icmp6 ')->expression() === 'arp or icmp6', 'Custom filter differs.');
foreach ([[1, 'none', ''], [30, 'unknown', ''], [30, 'custom', ' '], [30, 'custom', "arp\n"], [30, 'custom', str_repeat('a', 101)]] as [$days, $mode, $filter]) {
	try {
		CaptureOptions::fromFields(false, $days, $mode, $filter);
		throw new RuntimeException('Invalid capture options accepted.');
	} catch (InvalidField) {
	}
}
$page = PackageRegistration::installed($prefix)['andwatch'];
$fields = ['enabled' => true, 'interfaces' => [[
	'role' => 'lan', 'notifications' => true, 'retentionDays' => '15', 'filterMode' => 'custom', 'customFilter' => 'arp',
]]];
$doc = new DOMDocument();
$doc->loadXML('<freesense><interfaces><lan><enable/><if>em1</if></lan></interfaces></freesense>');
$draft = $page->draftFields('save', $fields);
$policy = MonitorPolicy::draft($draft['enabled'], $draft['interfaces'], $doc);
$policy->requireUnchangedBindings($doc);
expect($policy->bindings === ['lan' => 'em1'] && $policy->options['lan']->retentionDays === 15, 'Assigned settings differ.');
$doc->getElementsByTagName('if')->item(0)->textContent = 'em2';
try {
	$policy->requireUnchangedBindings($doc);
	throw new RuntimeException('Reassigned interface accepted.');
} catch (InvalidField) {
}
unset($fields['interfaces'][0]['customFilter']);
try {
	$page->draftFields('save', $fields);
	throw new RuntimeException('The shared form accepted a missing custom expression.');
} catch (InvalidField) {
}
$store = new ConfigurationStore(sys_get_temp_dir());
$settings = new Settings($store);
$doc
	->loadXML(
	'<freesense><interfaces><wan><enable/><if>em0</if></wan><lan><enable/><if>em1</if></lan></interfaces><installedpackages><other>preserve</other></installedpackages></freesense>');
$fresh = Settings::snapshot($doc);
expect(array_column($fresh['availableInterfaces'], 'role') === ['lan'], 'Uplink offered for monitoring.');
$fields['interfaces'][0]['customFilter'] = 'arp';
$saved = $settings->execute('save', $fields + ['revision' => $fresh['revision']], $doc);
expect($saved['interfaces'][0]['device'] === 'em1' && $saved['interfaces'][0]['current'], 'Saved interface differs.');
expect($doc->getElementsByTagName('other')->item(0)->textContent === 'preserve', 'Unrelated package data changed.');
$xml = $doc->saveXML();
try {
	$settings->execute('save', $fields + ['revision' => $fresh['revision']], $doc);
	throw new RuntimeException('Stale draft accepted.');
} catch (DomainException) {
}
expect($doc->saveXML() === $xml, 'Stale draft mutated configuration.');
$disabled = $settings->execute('save', ['enabled' => false, 'interfaces' => [], 'revision' => $saved['revision']], $doc);
expect($disabled['interfaces'] === [] && $disabled['inactiveInterfaces'] === $fields['interfaces'], 'Deselection lost preferences.');
$restored = $settings->execute('save', [
	'enabled' => true, 'interfaces' => $disabled['inactiveInterfaces'], 'revision' => $disabled['revision'],
], $doc);
expect($restored['interfaces'] === $saved['interfaces'] && $restored['inactiveInterfaces'] === [], 'Reselection did not restore preferences.');
echo "ANDwatch retention, capture presets, registered nested fields and assignment guards passed.\n";
