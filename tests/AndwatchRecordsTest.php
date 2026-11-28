<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Andwatch\Records;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Validation\InvalidField;

require __DIR__ . '/../../freesense/src/usr/local/FreeSense/autoload.php';
$package = __DIR__ . '/../net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local/FreeSense/lib/Packages/Andwatch';
require $package . '/Records.php';

$first = '2026-11-22 03:20:03 2m switch.example 192.0.2.17 02:00:00:00:01:AA Example Vendor Inc.';
$second = '2026-11-22 03:21:01 1m - 2001:0db8::17 02:00:00:00:01:BB';
$result = Records::parse($first . "\n" . $second . "\ninvalid record\n" . str_replace('192.0.2.17', 'not-an-ip', $first));
$rows = $result['records'];
if ($result['truncated'] || count($rows) !== 2 || $rows[0]['organization'] !== 'Example Vendor Inc.'
	|| $rows[0]['macAddress'] !== '02:00:00:00:01:aa' || $rows[1]['ipAddress'] !== '2001:db8::17') {
	throw new RuntimeException('Unexpected decoded records.');
}
if (Records::search($rows, 'any', 'text', 'VENDOR') !== [$rows[0]]
	|| Records::search($rows, 'ipAddress', 'regex', '^2001:') !== [$rows[1]]) {
	throw new RuntimeException('Unexpected text or regular expression result.');
}
try {
	Records::search($rows, 'any', 'regex', '(');
	throw new RuntimeException('An invalid expression was accepted.');
} catch (InvalidField) {
}
$bounded = Records::parse(str_repeat($first . "\n", Records::MAX_ROWS + 1));
if (!$bounded['truncated'] || count($bounded['records']) !== Records::MAX_ROWS) {
	throw new RuntimeException('Record limit did not produce a truncation indicator.');
}
$prefix = __DIR__ . '/../net-mgmt/FreeSense-pkg-ANDwatch/files/usr/local';
$registrations = PackageRegistration::installed($prefix);
$query = $registrations['andwatch-status'];
if ($query->query('role=lan&history=historical&mode=regex&search=%5E2001%3A') !== [
	'role' => 'lan', 'history' => 'historical', 'mode' => 'regex', 'search' => '^2001:',
] || $registrations['andwatch']->query('') !== []) {
	throw new RuntimeException('Package query schema did not retain validated input.');
}
foreach (['unknown=x', 'role=lan&role=opt1', 'search=%1F', 'history=unknown'] as $invalid) {
	try {
		$query->query($invalid);
		throw new RuntimeException('Invalid status query accepted.');
	} catch (InvalidArgumentException) {
	}
}
echo "ANDwatch record parsing, search and result limits passed.\n";
