<?php
/* Fleet controller tests: a controller that was away, and removing a firewall. Loaded by ../run.php (shares its variables). */

$rm = fleet_db();
$rm->exec('DELETE FROM boxes; DELETE FROM ops; DELETE FROM alerts; DELETE FROM state_log');
$rm_box = function (string $id, int $n, string $state = 'online', ?int $seen = null) use ($rm): array {
	$rm->prepare("INSERT INTO boxes (node_id, name, label, host_no, overlay, wg_pub, api_key, cert_sha256, role, joined, last_seen, state, status) VALUES (?, ?, ?, ?, ?, ?, 'k', 'c', 'managed', 1, ?, ?, '{}')")
	    ->execute(array($id, $id, 'Label ' . $id, $n, "fd00::{$n}", "wg-{$id}", $seen, $state));
	return fleet_box_get($id);
};

/* The controller was off for ten minutes: the first missed check does not make its firewalls offline, silence after that does. */
$rm_now = time();
$rm_b = $rm_box('n-rm-0001', 811, 'online', $rm_now - 600);
$rm_off = $rm_box('n-rm-0002', 812, 'offline', $rm_now - 9000);
$rm_new = $rm_box('n-rm-0003', 813, 'new');
fleet_setting_set('poll_alive', (string)($rm_now - 600));
fleet_poll_alive($rm_now);
$s1 = fleet_poll_result($rm_b, null, 'x', $rm_now, 15);
$s2 = fleet_poll_result(fleet_box_get('n-rm-0001'), null, 'x', $rm_now + 60 * fleet_opt('silent_offline') + 1, 15);
check(($s1 === 'online') && ($s2 === 'offline'), "a firewall is not offline because the controller was away ({$s1}), only when it stays silent after that ({$s2})");
check((fleet_poll_result($rm_off, null, 'x', $rm_now, 15) === 'offline') && (fleet_poll_result($rm_new, null, 'x', $rm_now, 15) === 'new'),
    'one that was offline before stays offline, and one that never answered is not online');
fleet_setting_set('poll_resumed', '0');
fleet_poll_alive($rm_now + 60);
check(fleet_setting('poll_resumed') === '0', 'polls a minute apart are no gap');

/* Removing a firewall: everything about it goes, its history and backups stay. */
$rm->exec("INSERT INTO fleet_groups (id, name, created) VALUES (9001, 'rm-group', 1)");
$rm->exec("INSERT INTO box_groups (node_id, group_id) VALUES ('n-rm-0001', 9001)");
$rm->exec("INSERT INTO samples (node_id, time) VALUES ('n-rm-0001', 5)");
$rm->exec("INSERT INTO compliance (node_id, rule_id, state, detail, checked) VALUES ('n-rm-0001', 'VER-001', 'fail', 'x', 1)");
$rm->exec("INSERT INTO backups (node_id, time, reason, who, sha256, size, file) VALUES ('n-rm-0001', {$rm_now}, 'nightly', 'x', 'aa', 1, 'n-rm-0001/x')");
fleet_setting_set('replica_status', json_encode(array('n-rm-0001' => array('time' => 1), 'n-rm-0002' => array('time' => 1))));
$rm_op = fleet_op_start('n-rm-0001', 'backup', 'Backing up', 't');
$rm_no = null;
try {
	fleet_box_remove('n-rm-0001', 't');
} catch (RuntimeException $e) {
	$rm_no = $e->getMessage();
}
check(($rm_no !== null) && (fleet_box_get('n-rm-0001') !== null), 'a firewall with something running on it is not removed');
fleet_op_set($rm_op, 'done', 'ok');
$rm_g = fleet_op_group_start('update_group', 'Update', 't');
$rm_q = fleet_op_start('n-rm-0001', 'update', 'Waiting', 't', $rm_g, 'queued');
$rm_said = fleet_box_remove('n-rm-0001', 't');
$rm_left = array();
foreach ($rm->query("SELECT m.name FROM sqlite_master m WHERE m.type = 'table' AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'node_id')")->fetchAll(PDO::FETCH_COLUMN) as $t) {
	if (!in_array($t, array('audit', 'ops', 'alerts', 'backups', 'invitations', 'schedules'), true) && ((int)$rm->query("SELECT COUNT(*) FROM {$t} WHERE node_id = 'n-rm-0001'")->fetchColumn() > 0 ||
	    !in_array($t, FLEET_BOX_TABLES, true))) {
		$rm_left[] = $t;
	}
}
check(empty($rm_left), 'no table keeps a row about a removed firewall: ' . implode(', ', $rm_left));
check(($rm->query("SELECT COUNT(*) FROM backups WHERE node_id = 'n-rm-0001'")->fetchColumn() == 1) && ($rm->query("SELECT COUNT(*) FROM audit WHERE action = 'removed' AND node_id = 'n-rm-0001'")->fetchColumn() == 1) &&
    (array_keys(json_decode((string)fleet_setting('replica_status'), true)) === array('n-rm-0002')), 'its backups and the audit entry stay');
check(($rm->query("SELECT state FROM ops WHERE id = {$rm_q}")->fetchColumn() === 'skipped') && ($rm->query("SELECT state FROM ops WHERE id = {$rm_g}")->fetchColumn() === 'done') &&
    (strpos($rm_said, 'Leave the fleet') !== false), 'what waited for it is skipped, and the admin is told when the firewall could not be');
fleet_backup_prune('t', $rm_now + 86400 * (fleet_opt('keep_removed') + 1));
check($rm->query("SELECT COUNT(*) FROM backups WHERE node_id = 'n-rm-0001'")->fetchColumn() == 0, 'its backups go after the time set for removed firewalls');
check((fleet_poll_result($rm_b, array('version' => '1'), '', $rm_now, 15) === 'online') && ($rm->query("SELECT COUNT(*) FROM state_log WHERE node_id = 'n-rm-0001'")->fetchColumn() == 0),
    'a check that was under way when it was removed records nothing');
fleet_setting_set('poll_resumed', '0');
$rm->exec("DELETE FROM boxes; DELETE FROM ops; DELETE FROM alerts; DELETE FROM state_log; DELETE FROM fleet_groups WHERE id = 9001; DELETE FROM settings WHERE name = 'replica_status'");
