<?php
/* Fleet controller tests: rollouts against a pretend firewall, inherited locks and cancelled group runs. Loaded by ../run.php (shares its variables). */

$fk = fleet_db();
$fk->exec('DELETE FROM ops; DELETE FROM rollouts; DELETE FROM boxes; DELETE FROM alerts');
$fk_state = "{$data}/fake-box.json";
$fk_pem = "{$data}/fake-box.pem";
file_put_contents($fk_pem, fleet_tls_pem());
file_put_contents($fk_state, '{}');
$fk_srv = proc_open(array(PHP_BINARY, __DIR__ . '/../fake-box.php', $fk_pem, $fk_state), array(1 => array('file', '/dev/null', 'w')), $fk_pipes);
for ($i = 0; ($i < 50) && !is_file("{$fk_state}.ready"); $i++) {
	usleep(100000);
}
register_shutdown_function(function () use ($fk_srv) { proc_terminate($fk_srv); });
$fk_box = function (string $id, int $n, string $level = '{"api_level": 21}') use ($fk_pem): array {
	fleet_db()->prepare("INSERT INTO boxes (node_id, name, label, host_no, overlay, wg_pub, api_key, cert_sha256, role, joined, last_seen, state, status) VALUES (?, ?, ?, ?, '127.0.0.1', ?, ?, ?, 'managed', 1, ?, 'online', ?)")
	    ->execute(array($id, $id, $id, $n, "wg-{$id}", fleet_seal('k', fleet_master_key()), fleet_cert_fingerprint((string)file_get_contents($fk_pem)), time(), $level));
	return fleet_box_get($id);
};
$fk_boxes = array($fk_box('n-ro-0001', 801), $fk_box('n-ro-0002', 802), $fk_box('n-ro-0003', 803));
$fk_states = function (int $op): string {
	return implode(',', array_column(fleet_db()->query("SELECT state FROM ops WHERE parent = {$op} ORDER BY id")->fetchAll(), 'state'));
};

/* A ring updates one firewall at a time, through the real update call, and a failure pauses it. */
$fk_op = fleet_rollout_start(array('rings' => array(array(0, 'Everyone else', null, $fk_boxes)), 'skip' => array()), '1.2.1', 86400, 't');
$fk_now = time();
fleet_rollouts_tick($fk_now);
$fk_first = $fk_states($fk_op);
fleet_rollouts_tick($fk_now + 60);
$fk_second = $fk_states($fk_op);
$fk_data = json_decode((string)$fk->query("SELECT data FROM ops WHERE parent = {$fk_op} ORDER BY id LIMIT 1")->fetchColumn(), true);
check(($fk_first === 'running,queued,queued') && ($fk_second === 'running,queued,queued'), "a rollout updates one firewall of a ring at a time ({$fk_first} then {$fk_second})");
check(($fk_data === array('ring' => 0, 'from' => '1.2.0', 'to' => '1.2.1')), 'an updating task keeps its ring');
check(count(array_keys(json_decode((string)file_get_contents($fk_state), true)['log'], 'GET /api/v1/config/revisions/current', true)) === 1 &&
    ($fk->query("SELECT reason FROM backups WHERE node_id = 'n-ro-0001'")->fetchColumn() === 'update'), 'and is backed up first');
fleet_op_set((int)$fk->query("SELECT id FROM ops WHERE parent = {$fk_op} ORDER BY id LIMIT 1")->fetchColumn(), 'failed', 'Rolled back');
fleet_rollouts_tick($fk_now + 120);
fleet_rollouts_tick($fk_now + 180);
check(($fk_states($fk_op) === 'failed,queued,queued') && ($fk->query('SELECT state FROM rollouts')->fetchColumn() === 'paused'), 'a failed update pauses the rollout and nothing else starts');

/* No backup, no update: the task fails and says so. */
fleet_rollout_resume((int)$fk->query('SELECT id FROM rollouts')->fetchColumn(), 't');
file_put_contents($fk_state, '{"no_config": true}');
fleet_rollouts_tick($fk_now + 240);
check(($fk_states($fk_op) === 'failed,failed,queued') && !in_array('POST /api/v1/management/update', json_decode((string)file_get_contents($fk_state), true)['log'], true) &&
    (strpos((string)$fk->query("SELECT text FROM ops WHERE parent = {$fk_op} AND state = 'failed' ORDER BY id DESC LIMIT 1")->fetchColumn(), 'The backup before the update failed') !== false),
    'a firewall whose backup fails is not updated, and the task says why');
file_put_contents($fk_state, '{}');
$fk->exec('DELETE FROM ops; DELETE FROM rollouts');

/* The time a task waited in line does not count: a late reboot is not "timed out" before the firewall got the request. */
$fk_t = fleet_op_start('n-ro-0001', 'reboot', 'Waiting', 't', null, 'queued');
$fk->exec("UPDATE ops SET started = started - 7200 WHERE id = {$fk_t}");
fleet_op_claim($fk_t);
fleet_ops_follow($fk_boxes[0], array('boot_time' => 100), time());
check($fk->query("SELECT state FROM ops WHERE id = {$fk_t}")->fetchColumn() === 'running', 'a task that waited two hours starts its clock when it starts');
$fk->exec('DELETE FROM ops');

/* A background process started while a lock is held does not keep it (the poll starts scheduled reboots that wait for the poll). */
$fk_lock = fleet_node_lock('n-ro-lock');
exec('nohup sleep 5 > /dev/null 2>&1 & echo $!');
fclose($fk_lock);
$fk_try = fopen(FLEET_DATA . '/op-' . substr(hash('sha256', 'n-ro-lock'), 0, 16) . '.lock', 'ce');
check(flock($fk_try, LOCK_EX | LOCK_NB), 'a background process does not inherit a lock');
fclose($fk_try);
$fk_plain = array();
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$repo}/sysutils/FreeSense-pkg-Fleet/files/usr/local", FilesystemIterator::SKIP_DOTS)) as $f) {
	if (preg_match("/fopen\\([^\n]*\\.lock[^\n]*, 'c'\\)/", (string)file_get_contents($f->getPathname()))) {
		$fk_plain[] = $f->getFilename();
	}
}
check(empty($fk_plain), 'every lock file is opened with close-on-exec: ' . implode(', ', $fk_plain));

/* Cancelling a group backup: what waited stays skipped although the backup process goes on. */
$fk_g = fleet_op_group_start('backup_all', 'Back up all', 't');
fleet_op_hold($fk_g);
check(fleet_op_runner_alive($fk_g), 'a group backup counts as alive while its process works on it');
$fk_a = fleet_op_start('n-ro-0001', 'backup', 'Waiting', 't', $fk_g, 'queued');
fleet_op_cancel($fk_g, 't');
check(!fleet_op_claim($fk_a, 'Backing up') && ($fk->query("SELECT state FROM ops WHERE id = {$fk_a}")->fetchColumn() === 'skipped'), 'a cancelled backup task is not started again');
/* A copy sync that takes longer than the stale limit is not reaped while it works. */
$fk_g2 = fleet_op_group_start('replica_sync', 'Sync', 't');
$fk_b = fleet_op_start('n-ro-0002', 'replica', 'Copying', 't', $fk_g2);
$fk->exec("UPDATE ops SET updated = updated - 7200 WHERE id IN ({$fk_g2}, {$fk_b})");
fleet_op_hold($fk_g2);
fleet_ops_reap(time());
check($fk->query("SELECT state FROM ops WHERE id = {$fk_b}")->fetchColumn() === 'running', 'a long copy sync is not reported as dead');
fleet_op_hold($fk_g, false);
fleet_op_hold($fk_g2, false);
check(!fleet_op_runner_alive($fk_g2), 'and its lock is free when it is done');
foreach (array($fk_g, $fk_g2) as $i) {
	@unlink("/var/run/fleet-op-{$i}.lock");
}
$fk->exec("DELETE FROM ops; DELETE FROM boxes; DELETE FROM backups WHERE node_id LIKE 'n-ro-%'");
