<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\ActivityLog;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/ActivityLog.php';
function activityCheck(bool $ok, string $reason): void {
	if (!$ok) throw new RuntimeException($reason);
}
$db = ['identity' => ['private' => 'TEST_PRIVATE'], 'nodes' => [['callback' => 'TEST_CALLBACK']]];
activityCheck(ActivityLog::listing($db, []) === [] && !isset($db['activity']), 'Listing an old vault modified it.');
for ($i = 0; $i < 260; $i++) ActivityLog::record($db, 'Group created', 'Branch '.$i);
ActivityLog::record($db, 'DNS apply', 'Canary', 'Delivery unconfirmed', 'Branch DNS');
$events = ActivityLog::listing($db, []);
activityCheck(count($events) === 256 && $events[0]['subject'] === 'Canary' && end($events)['subject'] === 'Branch 5', 'Incorrect retention or ordering.');
activityCheck(ActivityLog::listing($db, ['q' => 'branch dns','state' => 'attention']) === [$events[0]], 'Result/search filter failed.');
foreach ([['unknown','Done'],['DNS apply','TEST_CALLBACK']] as [$action, $result]) {
	try { ActivityLog::record($db, $action, 'Canary', $result); throw new RuntimeException('Unexpected activity vocabulary was stored.'); } catch (LogicException) {}
}
$db['activity'][0]['callback'] = 'TEST_EXTRA_FIELD';
activityCheck(!str_contains(json_encode(ActivityLog::listing($db, []), JSON_THROW_ON_ERROR), 'TEST_'), 'Activity leaked private fields.');
$db['nodes']['node-aabbccddeeff1234'] = ['label'=>'Canary'];
ActivityLog::record($db,'Connection saved','Canary',node:'node-aabbccddeeff1234');
$selected = ActivityLog::listing($db,['node'=>'node-aabbccddeeff1234']);
activityCheck(count($selected)===1 && $selected[0]['action']==='Connection saved', 'Node filter matched another record with the same label.');
echo "Bounded, filtered and sanitized Fleet activity passed.\n";
