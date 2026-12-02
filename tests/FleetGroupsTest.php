<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Packages\Fleet\ControllerGroups;
use FreeSense\Packages\Fleet\ControllerVault;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__, 2).'/freesense/src/usr/local/FreeSense/autoload.php';
$source = dirname(__DIR__).'/sysutils/FreeSense-pkg-Fleet/files/usr/local/FreeSense/lib/Packages/Fleet/';
require $source.'ControllerVault.php';
require $source.'ActivityLog.php';
require $source.'ControllerGroups.php';

function expectGroup(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function groupFailure(callable $fn, string $field): void {
	try { $fn(); } catch (InvalidField $e) { expectGroup($e->field === $field, 'Unexpected invalid field.'); return; }
	throw new RuntimeException("Expected $field refusal.");
}
$dir = sys_get_temp_dir().'/fs-fleet-groups-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$vault = new ControllerVault($dir.'/config');
	$groups = new ControllerGroups($vault);
	$initial = $groups->view();
	expectGroup($initial['groups'] === [] && $initial['members'] === [] && !is_dir($vault->directory), 'Inventory read created private state.');
	$nodes = ['node-'.str_repeat('1', 16), 'node-'.str_repeat('2', 16)];
	$vault->transaction(static function (array &$db) use ($nodes): void {
		foreach ($nodes as $i => $node) $db['nodes'][$node] = ['node' => $node, 'label' => 'Site '.$i, 'hostname' => 'test-'.$i, 'private' => 'SENSITIVE_TEST_MARKER'];
	});
	$first = $groups->view();
	$save = ['revision' => $first['revision'], 'name' => 'München', 'description' => 'Retail branches', 'members' => $nodes, 'color' => '3'];
	$groups->change('save', $save);
	$after = $groups->view();
	$id = $after['groups'][0]['id'];
	expectGroup($groups->view('g:'.$id)['members'] === $nodes && $groups->view('n:'.$nodes[1])['members'] === [$nodes[1]], 'Target expansion failed.');
	expectGroup(!str_contains(json_encode($after, JSON_THROW_ON_ERROR), 'SENSITIVE_TEST_MARKER'), 'Group view disclosed private enrollment data.');
	try { $groups->change('save', $save); throw new LogicException('Stale save accepted.'); } catch (DomainException) {}
	$save['revision'] = $after['revision'];
	groupFailure(fn() => $groups->change('save', ['name' => 'MÜNCHEN'] + $save), 'name');
	groupFailure(fn() => $groups->change('save', ['name' => 'ALL FIREWALLS'] + $save), 'name');
	groupFailure(fn() => $groups->change('save', ['name' => 'Empty', 'members' => ['unknown']] + $save), 'members');
	$groups->change('save', ['name' => 'Canary', 'members' => [$nodes[0]]] + $save);
	$all = $groups->view();
	$canary = $all['groups'][0]['id'];
	$resolved = $vault->inspect(static fn(array $db): array => ControllerGroups::resolve($db, ['g:'.$id,'g:'.$canary,'n:'.$nodes[1]]));
	expectGroup($resolved === $nodes, 'Overlapping targets scheduled duplicate work.');
	$groups->change('save', ['id' => $id, 'revision' => $all['revision'], 'members' => []] + $save);
	expectGroup((new ControllerGroups(new ControllerVault($dir.'/config')))->view('g:'.$id)['members'] === [], 'Group change did not survive reopen.');
	$groups->change('delete', ['id' => $id, 'revision' => $groups->view()['revision']]);
	groupFailure(fn() => $groups->view('g:'.$id), 'target');
	expectGroup($groups->view()['members'] === $nodes && $groups->view('g:'.$canary)['members'] === [$nodes[0]], 'Deleting a group changed another group or enrollment.');
	$history = $vault->inspect(static fn(array $db): array => array_column(FreeSense\Packages\Fleet\ActivityLog::listing($db, []), 'action'));
	expectGroup($history === ['Group deleted','Group changed','Group created','Group created'], 'Rejected group writes changed activity.');
	echo "Fleet group inventory, independent overlapping targets, custody and stale changes passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() && !$file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
