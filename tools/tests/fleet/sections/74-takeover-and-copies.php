<?php
/* Fleet controller tests: failing back, old standby copies, off-site versions and hostile archives. Loaded by ../run.php (shares its variables). */

$tk = fleet_db();
$tk->exec("DELETE FROM backups");
$tk_box = array('node_id' => 'n-tk-0001', 'label' => 'Tk');
$tk_xml = function (int $n): string { return "<?xml version=\"1.0\"?><freesense><version>1</version><n>{$n}</n></freesense>"; };
$tk_now = time();
list(, $tk_old) = fleet_backup_store($tk_box, $tk_xml(1), 'nightly', 't', $tk_now - 30 * 86400);
list(, $tk_new) = fleet_backup_store($tk_box, $tk_xml(2), 'nightly', 't', $tk_now);
/* A file here that the copy's database does not know is not kept. */
file_put_contents(FLEET_BACKUP_DIR . '/n-tk-0001/20200101-000000-aaaaaaaaaaaa.xml.enc', 'stray');
$tk_bundle = fleet_self_bundle();
fleet_recover_apply(array(fleet_master_key(), $tk_bundle, array($tk_new['file'] => (string)file_get_contents(FLEET_BACKUP_DIR . '/' . $tk_new['file']))), true, 't');
$tk = fleet_db();
check((fleet_backup_read($tk_old) === $tk_xml(1)) && (fleet_backup_read($tk_new) === $tk_xml(2)) && !is_file(FLEET_BACKUP_DIR . '/n-tk-0001/20200101-000000-aaaaaaaaaaaa.xml.enc'),
    'taking over keeps the older backups this server already has');
unlink(FLEET_BACKUP_DIR . '/' . $tk_old['file']);
$tk_v = fleet_backup_verify_all('t')['n-tk-0001'];
check(!fleet_backup_here($tk_old) && ($tk_v['problems'] === array()) && ($tk_v['missing'] === 1), 'a backup whose file is elsewhere is counted as missing, not as damaged');
$tk->exec("DELETE FROM backups WHERE node_id = 'n-tk-0001'");
exec('rm -rf ' . escapeshellarg(FLEET_BACKUP_DIR . '/n-tk-0001'));

/* The copy on a standby. */
check(!fleet_standby_copy_old($tk_now - 600, 5, $tk_now) && fleet_standby_copy_old($tk_now - 1000, 5, $tk_now) && !fleet_standby_copy_old($tk_now - 3600, 30, $tk_now) && fleet_standby_copy_old($tk_now - 5500, 30, $tk_now) &&
    !fleet_standby_copy_old(0, 5, $tk_now), 'a standby copy is old after three missed renewals (at least 15 minutes)');
$tk->exec('DELETE FROM alerts');
fleet_standby_pairing_save(array('role' => 'primary', 'peer_addr' => '203.0.113.9', 'peer_seen' => $tk_now, 'token' => random_bytes(32), 'key' => random_bytes(32), 'created' => 1));
file_put_contents(FLEET_STANDBY_OUTBOX, 'x');
touch(FLEET_STANDBY_OUTBOX, $tk_now - 7200);
fleet_standby_watch_tick($tk_now);
fleet_standby_watch_tick($tk_now);
touch(FLEET_STANDBY_OUTBOX, $tk_now);
fleet_standby_watch_tick($tk_now);
check($tk->query('SELECT group_concat(event) FROM (SELECT event FROM alerts ORDER BY id)')->fetchColumn() === 'standby_problem,standby_ok', 'the primary says once that it makes no new copies although the standby keeps fetching, and once when it does again');
@unlink(FLEET_STANDBY_OUTBOX);
@unlink(FLEET_STANDBY_PAIRING);
$tk->exec('DELETE FROM alerts');

/* Where a firewall finds its controllers. */
check((fleet_standby_box_endpoints('tailscale', 'hq:1', '100.64.0.1:1', 'sb:1') === array('100.64.0.1:1', 'hq:1', 'sb:1')) && (fleet_standby_box_endpoints('tunnel', 'hq:1', '100.64.0.1:1', '') === array('hq:1')) &&
    (fleet_standby_box_endpoints('tailscale', '', '100.64.0.1:1', '') === array('100.64.0.1:1')) && (fleet_standby_box_endpoints('tailscale', '100.64.0.1:1', '100.64.0.1:1', '') === array('100.64.0.1:1')),
    'a firewall that joined over Tailscale finds this controller at its tailnet address first');

/* Off-site: a second recovery key leaves only its own envelope, and a recovery finds the right one whatever the order. */
$tk_names = array('fleet-ctl.recovery.aaaaaaaaaaaa.blob', 'fleet-ctl.recovery.aaaaaaaaaaaa.json', 'fleet-ctl.recovery.0bbbbbbbbbbb.blob', 'fleet-ctl.recovery.0bbbbbbbbbbb.json',
    'fleet-ctl.self.5.cccccccccccc.blob', 'fleet-ctl.self.5.cccccccccccc.json');
$tk_want = array('ctl.recovery' => 'aaaaaaaaaaaa');
check((fleet_offsite_held($tk_names, $tk_want)['ctl.recovery'] === 'aaaaaaaaaaaa') &&
    (fleet_offsite_stale(fleet_offsite_versions($tk_names), $tk_want, array('ctl.self.5')) === array(array('ctl.recovery', '0bbbbbbbbbbb'), array('ctl.self.5', 'cccccccccccc'))),
    'the envelope of an earlier recovery key is deleted off-site');
$tk_dir = "{$data}/two-keys";
mkdir($tk_dir, 0700);
$tk_put = function (string $id, string $bytes) use ($tk_dir): void {
	file_put_contents("{$tk_dir}/{$id}.blob", $bytes);
	file_put_contents("{$tk_dir}/{$id}.json", json_encode(array('sha256' => hash('sha256', $bytes), 'label' => 'x')));
};
$tk_key = fleet_recovery_key_new();
$tk_put('ctl.recovery', fleet_seal(fleet_master_key(), fleet_recovery_kek(fleet_recovery_key_bytes(fleet_recovery_key_new()))));
$tk_put('ctl.recovery.0bbbbbbbbbbb', fleet_seal(fleet_master_key(), fleet_recovery_kek(fleet_recovery_key_bytes($tk_key))));
$tk_put('ctl.self.5', fleet_seal(gzencode(json_encode(array('format' => 'freesense-fleet-self-v1'))), fleet_master_key()));
check(fleet_recover_open($tk_dir, $tk_key)[0] === fleet_master_key(), 'a recovery with two envelopes uses the one the key opens');

/* Uploaded archives. */
$tk_out = "{$data}/unpacked";
mkdir($tk_out, 0700);
$tk_tar = "{$data}/upload.fsfa";
$tk_try = function (int $files = FLEET_ARCHIVE_MAX_FILES, int $bytes = FLEET_ARCHIVE_MAX_BYTES) use ($tk_tar, $tk_out): string {
	try {
		fleet_archive_unpack($tk_tar, $tk_out, $files, $bytes);
		return 'ok';
	} catch (RuntimeException $e) {
		return $e->getMessage();
	}
};
exec('tar -czf ' . escapeshellarg($tk_tar) . ' -C ' . escapeshellarg($tk_dir) . ' .');
check(($tk_try() === 'ok') && is_file("{$tk_out}/ctl.self.5.blob") && (strpos($tk_try(3), 'too large') !== false) && (strpos($tk_try(100, 50), 'too large') !== false), 'an archive is unpacked only within its limits');
symlink('/etc/passwd', "{$tk_dir}/cfg.n.1.blob");
exec('tar -czf ' . escapeshellarg($tk_tar) . ' -C ' . escapeshellarg($tk_dir) . ' .');
$tk_link = $tk_try();
file_put_contents($tk_tar, 'not an archive');
check((strpos($tk_link, 'not a Fleet archive') !== false) && (strpos($tk_try(), 'not a Fleet archive') !== false), 'an archive with a link in it, or none at all, is refused');
check((fleet_archive_entry('-rw-------  0 root   wheel     123 Nov  1 10:00 ./cfg.node-1.5.blob') === array(123, './cfg.node-1.5.blob')) && (fleet_archive_entry('drwx------  0 root   wheel       0 Nov  1 10:00 ./') === array(0, './')) &&
    (fleet_archive_entry('-rw-------  0 root   wheel     123 Nov  1 10:00 ../x.blob') === null) && (fleet_archive_entry('-rw-------  0 root   wheel     123 Nov  1 10:00 a/b.blob') === null) &&
    (fleet_archive_entry('hrw-------  0 root   wheel       0 Nov  1 10:00 ./a.blob link to /etc/x') === null), 'the archive list of FreeBSD tar is read the same way');
exec('rm -rf ' . escapeshellarg($tk_dir) . ' ' . escapeshellarg($tk_out) . ' ' . escapeshellarg($tk_tar));
