<?php
/* Fleet controller tests: what the self-check says about the background parts. Loaded by ../run.php (shares its variables). */

check((fleet_ctl_enroll_missing(true, true) === '') && (fleet_ctl_enroll_missing(true, false) === 'its PHP process stopped') && (fleet_ctl_enroll_missing(false, true) === 'its web server stopped') &&
    (fleet_ctl_enroll_missing(false, false) === 'not running'), 'the enrollment endpoint needs both of its processes');
file_put_contents("{$data}/a.pid", (string)getmypid());
check(fleet_ctl_pid_alive("{$data}/a.pid") && !fleet_ctl_pid_alive("{$data}/none.pid"), 'a process is alive or not, by its pid file');
fleet_setting_set('poll_error_ha', json_encode(array('time' => time() - 60, 'text' => 'boom')));
fleet_setting_set('poll_error_old', json_encode(array('time' => time() - 90000, 'text' => 'long ago')));
check(array_keys(fleet_poll_errors(time())) === array('ha'), 'the self-check shows the errors of the last day');
fleet_db()->exec("DELETE FROM settings WHERE name LIKE 'poll_error_%'");

/* A roll-up that fails half-way changes nothing and leaves no transaction open. */
$bh = fleet_db();
$bh_t = intdiv(time() - 4 * 86400, 3600) * 3600 + 60;
$bh->exec("DELETE FROM samples; DELETE FROM samples_hourly; INSERT INTO samples (node_id, time, cpu) VALUES ('n-bh', {$bh_t}, 5)");
$bh->exec("CREATE TRIGGER bh_fail BEFORE DELETE ON samples BEGIN SELECT RAISE(FAIL, 'disk full'); END");
fleet_setting_set('samples_rolled', '0');
$bh_failed = false;
try {
	fleet_samples_rollup(time());
} catch (Throwable $e) {
	$bh_failed = true;
}
check($bh_failed && !$bh->inTransaction() && ($bh->query('SELECT COUNT(*) FROM samples_hourly')->fetchColumn() == 0) && ($bh->query('SELECT COUNT(*) FROM samples')->fetchColumn() == 1),
    'an hourly roll-up that fails is undone and does not hold the store');
$bh->exec('DROP TRIGGER bh_fail; DELETE FROM samples');

/* A busy disk: writers wait for each other instead of failing, and a failed check of one firewall is no crash. */
check((int)fleet_db()->query('PRAGMA busy_timeout')->fetchColumn() === 20000, 'the store waits up to 20 seconds for another writer');
$pollrun = (string)file_get_contents($repo . '/sysutils/FreeSense-pkg-Fleet/files/usr/local/sbin/freesense-fleet-poll');
$pollone = substr($pollrun, (int)strpos($pollrun, "=== 'one') {"), 900);
check((strpos($pollone, 'catch (Throwable $e)') !== false) && (strpos($pollone, 'echo json_encode($out);') !== false), 'the check of one firewall always answers with a state');
