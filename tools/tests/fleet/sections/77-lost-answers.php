<?php
/* Fleet controller tests: answers of a firewall that get lost around a change window (the pretend firewall of section 70 still runs). Loaded by ../run.php (shares its variables). */

$lo_log = function () use ($fk_state): array { return (array)(json_decode((string)file_get_contents($fk_state), true)['log'] ?? array()); };
$lo_nap = function (int $s): void {};
$lo_box = $fk_box('n-lo-0001', 821);
$lo_old = $fk_box('n-lo-0002', 822, '{"api_level": 20}');

/* A lost answer to "begin": the same window is asked for again. */
file_put_contents($fk_state, '{"drop": ["begin"]}');
$lo_id = fleet_confirm_open($lo_box, 60, 'Test', $lo_nap);
$lo_st = json_decode((string)file_get_contents($fk_state), true);
check((count($lo_st['log']) === 2) && (end($lo_st['begun']) === $lo_id) && (count(array_keys($lo_st['begun'], $lo_id, true)) === 1), 'a window whose answer got lost is asked for again under the same id');
/* A firewall that cannot repeat it is asked once. */
file_put_contents($fk_state, '{"drop": ["begin"]}');
$lo_no = null;
try {
	fleet_confirm_open($lo_old, 60, 'Test', $lo_nap);
} catch (RuntimeException $e) {
	$lo_no = $e->getMessage();
}
check(($lo_no !== null) && (count($lo_log()) === 1), 'an older firewall is asked once');

/* A restore: the confirmation gets lost, then arrives; and one that came too late says so. */
list(, $lo_row) = fleet_backup_store($lo_box, '<?xml version="1.0"?><freesense><version>1</version><restore/></freesense>', 'manual', 't', time() - 100);
file_put_contents($fk_state, '{"drop": ["begin", "confirm"]}');
$lo_said = fleet_backup_restore($lo_box, $lo_row, 't', $lo_nap);
check((strpos($lo_said, 'the restore was kept') !== false) && (count(preg_grep('#/confirm$#', $lo_log())) === 2) && (count(array_keys($lo_log(), 'POST /api/v1/management/restore', true)) === 1),
    'a restore survives lost answers around it and is sent once');
file_put_contents($fk_state, '{"revert": true}');
$lo_late = null;
try {
	fleet_backup_restore($lo_box, $lo_row, 't', $lo_nap);
} catch (RuntimeException $e) {
	$lo_late = $e->getMessage();
}
check(($lo_late !== null) && (strpos($lo_late, 'put its previous configuration back') !== false) && (count(preg_grep('#/confirm$#', $lo_log())) === 1), 'a restore the firewall took back is reported at once');

/* Busy for a moment: asked again. The window ended before the restore: nothing was restored, and that is what it says. */
file_put_contents($fk_state, '{"busy": ["begin", "restore", "confirm"]}');
$lo_said = fleet_backup_restore($lo_box, $lo_row, 't', $lo_nap);
check((strpos($lo_said, 'the restore was kept') !== false) && (count(array_keys($lo_log(), 'POST /api/v1/management/restore', true)) === 2), 'a firewall that is busy for a moment is asked again');
file_put_contents($fk_state, '{"ended": true}');
$lo_ended = null;
try {
	fleet_backup_restore($lo_box, $lo_row, 't', $lo_nap);
} catch (RuntimeException $e) {
	$lo_ended = $e->getMessage();
}
check(strpos((string)$lo_ended, 'nothing was changed') !== false, 'a restore after the window ended changed nothing and says so');

/* Taking a change back: repeated when the answer gets lost, and honest when the firewall kept it. */
file_put_contents($fk_state, '{"drop": ["cancel"]}');
$lo_c1 = fleet_confirm_cancel($lo_box, 'c-0123456789abcdef', $lo_nap);
file_put_contents($fk_state, '{"kept": true}');
$lo_c2 = fleet_confirm_cancel($lo_box, 'c-0123456789abcdef', $lo_nap);
file_put_contents($fk_state, '{"drop": ["cancel", "cancel", "cancel"]}');
$lo_c3 = fleet_confirm_cancel($lo_box, 'c-0123456789abcdef', $lo_nap);
check(($lo_c1 === 'reverted') && ($lo_c2 === 'confirmed') && ($lo_c3 === '') && (strpos(fleet_confirm_cancel_text(''), 'by itself at the deadline') !== false),
    'a rollback is only called one when the firewall said so');

/* User sync of an HA pair. */
$lo_hp = array('nodes' => array('a', 'b'), 'primary' => 'a');
check(fleet_ha_user_sync($lo_hp, array('a' => array('hasync' => array('sections' => array('rules', 'users'))))) && !fleet_ha_user_sync($lo_hp, array('a' => array('hasync' => array('sections' => array('rules'))))) &&
    !fleet_ha_user_sync(array('primary' => null) + $lo_hp, array()), 'a pair that pushes its users is pointed out');

/* Not while Fleet works on the partner. */
$lo_vip = json_encode(array('api_level' => 21, 'carp_vips' => array(array('vhid' => 9, 'address' => '10.9.9.1/24', 'state' => 'MASTER'))));
fleet_db()->prepare("UPDATE boxes SET status = ? WHERE node_id IN ('n-lo-0001', 'n-lo-0002')")->execute(array($lo_vip));
$lo_op = fleet_op_start('n-lo-0002', 'update', 'Restarting', 't');
$lo_pair = null;
try {
	fleet_backup_restore(fleet_box_get('n-lo-0001'), $lo_row, 't', $lo_nap);
} catch (RuntimeException $e) {
	$lo_pair = $e->getMessage();
}
check(strpos((string)$lo_pair, 'Its HA partner') === 0, 'a firewall is not restored while its HA partner updates');
fleet_db()->exec("DELETE FROM ops; DELETE FROM boxes; DELETE FROM backups WHERE node_id = 'n-lo-0001'; DELETE FROM alerts");
