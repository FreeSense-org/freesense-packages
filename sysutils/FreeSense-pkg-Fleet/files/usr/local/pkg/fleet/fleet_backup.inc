<?php
/*
 * fleet_backup.inc
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2026 The FreeSense Project
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Fleet Backup, part 1: the controller keeps a copy of every box's
 * config.xml. A backup is taken when a box's configuration changed (after a
 * quiet period, so a burst of saves gives one backup), every night, and on
 * request. Each file is encrypted with the controller's master key
 * (AES-256-GCM), read back and checked after writing, and listed in the
 * backups table. An unchanged configuration is not stored twice.
 */

require_once('fleet/fleet_store.inc');

define('FLEET_BACKUP_DIR', FLEET_DATA . '/backups');

/* ------------------------------------------------------------------ */
/* Pure                                                                */
/* ------------------------------------------------------------------ */

/* pure: why this is not a usable configuration, or null. */
function fleet_backup_problem(string $xml): ?string {
	if (trim($xml) === '') {
		return 'The box sent an empty configuration.';
	}
	$prev = libxml_use_internal_errors(true);
	$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
	libxml_clear_errors();
	libxml_use_internal_errors($prev);
	if ($doc === false) {
		return 'The configuration is not valid XML.';
	}
	if (!in_array($doc->getName(), array('freesense', 'pfsense'), true) || !isset($doc->version)) {
		return 'The file is not a FreeSense configuration.';
	}
	return null;
}

/* pure: what a backup says about itself: when the configuration was saved, why, and its config version. */
function fleet_backup_meta(string $xml): array {
	$meta = array('config_time' => null, 'description' => '', 'version' => '');
	if (preg_match('~<version>([^<]{1,20})</version>~', $xml, $m)) {
		$meta['version'] = $m[1];
	}
	if (preg_match('~<revision>(.*?)</revision>~s', $xml, $r)) {
		if (preg_match('~<time>(\d{1,12})</time>~', $r[1], $m)) {
			$meta['config_time'] = (int)$m[1];
		}
		if (preg_match('~<description>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</description>~s', $r[1], $m)) {
			$meta['description'] = mb_substr(html_entity_decode(trim($m[1]), ENT_QUOTES | ENT_XML1, 'UTF-8'), 0, 200);
		}
	}
	return $meta;
}

/*
 * pure: should the status check take an on-change backup now? Yes when the
 * box's configuration differs from the newest backup and was last saved at
 * least the backup_quiet setting (minutes) ago.
 */
function fleet_backup_due(?array $latest, array $status, int $now): bool {
	$rev = (array)($status['config_revision'] ?? array());
	$sha = (string)($rev['sha256'] ?? '');
	if (!preg_match('/^[0-9a-f]{64}$/D', $sha)) {
		return false;
	}
	if (($latest !== null) && hash_equals((string)$latest['sha256'], $sha)) {
		return false;
	}
	$quiet = 60 * fleet_opt('backup_quiet');
	/* The firewall reports its own times, so the time of the last backup here counts too. */
	if (($latest !== null) && (($now - (int)$latest['time']) < $quiet)) {
		return false;
	}
	return ($now - (int)($rev['time'] ?? 0)) >= $quiet;
}

/* pure: where a backup's file lives, relative to FLEET_BACKUP_DIR. */
function fleet_backup_file(string $node_id, int $time, string $sha256): string {
	return preg_replace('/[^A-Za-z0-9_-]/', '', $node_id) . '/' . gmdate('Ymd-His', $time) . '-' . substr($sha256, 0, 12) . '.xml.enc';
}

/* pure: the words for why a backup was taken. */
function fleet_backup_reason_text(string $reason): string {
	$names = array('change' => 'Configuration changed', 'nightly' => 'Nightly', 'manual' => 'Backed up by hand', 'all' => 'Back up all',
	    'safety' => 'Before a restore', 'remediation' => 'Before a policy fix', 'template' => 'Before a template', 'users' => 'Before a users sync', 'update' => 'Before an update');
	return $names[$reason] ?? ucfirst($reason);
}

/* ------------------------------------------------------------------ */
/* Storage                                                             */
/* ------------------------------------------------------------------ */

function fleet_backup_latest(string $node_id): ?array {
	$q = fleet_db()->prepare('SELECT * FROM backups WHERE node_id = ? ORDER BY time DESC, id DESC LIMIT 1');
	$q->execute(array($node_id));
	$row = $q->fetch();
	return is_array($row) ? $row : null;
}

function fleet_backup_get(int $id): ?array {
	$q = fleet_db()->prepare('SELECT * FROM backups WHERE id = ?');
	$q->execute(array($id));
	$row = $q->fetch();
	return is_array($row) ? $row : null;
}

function fleet_backup_list(string $node_id, int $limit = 50): array {
	$q = fleet_db()->prepare('SELECT * FROM backups WHERE node_id = ? ORDER BY time DESC, id DESC LIMIT ' . max(1, $limit));
	$q->execute(array($node_id));
	return $q->fetchAll();
}

/* Is the file of a backup on this controller? After a takeover older ones can be on the other server or on firewalls that keep copies only. */
function fleet_backup_here(array $row): bool {
	return is_file(FLEET_BACKUP_DIR . '/' . $row['file']);
}

/* The configuration in a backup, or null when the file is missing or does not decrypt to what was stored. */
function fleet_backup_read(array $row): ?string {
	$sealed = @file_get_contents(FLEET_BACKUP_DIR . '/' . $row['file']);
	$xml = ($sealed === false) ? null : fleet_unseal($sealed, fleet_master_key());
	return (($xml !== null) && hash_equals((string)$row['sha256'], hash('sha256', $xml))) ? $xml : null;
}

/*
 * Store a configuration. Returns array('stored' | 'unchanged', backup row).
 * The file is written, read back and checked before the row is added.
 */
function fleet_backup_store(array $box, string $xml, string $reason, string $who, int $now): array {
	$problem = fleet_backup_problem($xml);
	if ($problem !== null) {
		throw new RuntimeException($problem);
	}
	$sha = hash('sha256', $xml);
	$latest = fleet_backup_latest($box['node_id']);
	/* "Unchanged" only while the file is really there (after a takeover it may not be): otherwise it is stored again. */
	if (($latest !== null) && hash_equals((string)$latest['sha256'], $sha) && fleet_backup_here($latest)) {
		return array('unchanged', $latest);
	}
	$file = fleet_backup_file($box['node_id'], $now, $sha);
	$path = FLEET_BACKUP_DIR . '/' . $file;
	if (!is_dir(dirname($path)) && !@mkdir(dirname($path), 0700, true)) {
		throw new RuntimeException('The backup directory could not be created.');
	}
	$free = @disk_free_space(dirname($path));
	if (($free !== false) && ($free < 512 * 1048576)) {
		throw new RuntimeException('The backup was not stored: less than 512 MB is free on the controller.');
	}
	$tmp = $path . '.tmp';
	if (@file_put_contents($tmp, fleet_seal($xml, fleet_master_key()), LOCK_EX) === false) {
		throw new RuntimeException('The backup could not be written. Check the free space on the controller.');
	}
	@chmod($tmp, 0600);
	rename($tmp, $path);
	$meta = fleet_backup_meta($xml);
	$row = array('node_id' => $box['node_id'], 'time' => $now, 'reason' => $reason, 'who' => $who, 'sha256' => $sha,
	    'size' => strlen($xml), 'file' => $file) + $meta;
	if (fleet_backup_read($row) === null) {
		@unlink($path);
		throw new RuntimeException('FLEET-E802: The backup failed its check after writing and was discarded.');
	}
	fleet_db()->prepare('INSERT INTO backups (node_id, time, reason, who, sha256, size, file, config_time, description, version)
	    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')->execute(array($row['node_id'], $now, $reason, $who, $sha, $row['size'], $file,
	    $meta['config_time'], $meta['description'], $meta['version']));
	$row['id'] = (int)fleet_db()->lastInsertId();
	fleet_audit($who, 'backup', "{$box['node_id']} ({$box['label']}): " . fleet_backup_reason_text($reason) . ', ' . substr($sha, 0, 12));
	return array('stored', $row);
}

/* One API call to a box over the tunnel. Returns array(status, JSON, raw body); a connection problem is a RuntimeException. */
function fleet_box_call(array $box, string $method, string $path, ?array $body = null): array {
	$key = (string)fleet_unseal((string)$box['api_key'], fleet_master_key());
	try {
		return fleet_conn_call($box, $method, $path, $body, $key);
	} catch (FleetJoinError $e) {
		throw new RuntimeException(fleet_poll_problem($e->fleet_code, $e->getMessage()));
	}
}

/* The firewall API level that takes a window id from the caller and answers a repeated begin or confirm the same way. */
define('FLEET_CONFIRM_ID_LEVEL', 21);

/*
 * Open a commit-confirm window on a firewall and return its id. The id is chosen here, so when the answer gets lost
 * the same request is sent again and gives the same window; a firewall on an older System names the window itself and
 * is asked once. Throws RuntimeException: nothing was changed (a window that may have opened ends by itself).
 */
function fleet_confirm_open(array $box, int $seconds, string $label, ?callable $sleep = null): string {
	$named = (int)((json_decode((string)($box['status'] ?? ''), true) ?: array())['api_level'] ?? 0) >= FLEET_CONFIRM_ID_LEVEL;
	$body = array('seconds' => $seconds, 'label' => $label) + ($named ? array('id' => 'c-' . bin2hex(random_bytes(8))) : array());
	for ($try = 1;; $try++) {
		try {
			list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/management/commit-confirm', $body);
		} catch (RuntimeException $e) {
			$code = 0;
			$json = array('error' => array('message' => $e->getMessage()));
		}
		$id = (string)($json['data']['id'] ?? '');
		if ((($code === 200) || ($code === 201)) && ($id !== '')) {
			return $id;
		}
		/* No answer, or busy for a moment: the same window again. */
		if (!$named || ($try >= 4) || !in_array($code, array(0, 503), true)) {
			throw new RuntimeException(fleet_box_error($code, (array)$json));
		}
		($sleep ?? 'sleep')(3);
	}
}

/*
 * Ask a firewall once to keep the change of a window. Returns array(result, why): 'confirmed'; 'reverted' (it already put
 * its snapshot back, or is doing so); '' when that is not known, and asking again is safe.
 */
function fleet_confirm_keep(array $box, string $id): array {
	try {
		list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/management/commit-confirm/' . rawurlencode($id) . '/confirm');
	} catch (RuntimeException $e) {
		return array('', $e->getMessage());
	}
	if (($code >= 200) && ($code < 300)) {
		return array('confirmed', '');
	}
	$why = fleet_box_error($code, (array)$json);
	return array((($code === 409) && in_array($json['error']['code'] ?? '', array('reverted', 'reverting'), true)) ? 'reverted' : '', $why);
}

/*
 * Have a firewall put the snapshot of a window back now. Returns 'reverted'; 'confirmed' when the change was kept
 * after all; '' when it did not say: it then puts the snapshot back at the deadline.
 */
function fleet_confirm_cancel(array $box, string $id, ?callable $sleep = null): string {
	for ($try = 1; $try <= 3; $try++) {
		try {
			list($code, $json) = fleet_box_call($box, 'DELETE', '/api/v1/management/commit-confirm/' . rawurlencode($id));
		} catch (RuntimeException $e) {
			$code = 0;
			$json = array();
		}
		if (($code >= 200) && ($code < 300)) {
			return 'reverted';
		}
		if (($code === 409) && (($json['error']['code'] ?? '') === 'confirmed')) {
			return 'confirmed';
		}
		if (!in_array($code, array(0, 503), true)) {
			break;
		}
		($sleep ?? 'sleep')(3);
	}
	return '';
}

/* pure: what became of a change that failed, for the end of its error message. $result: fleet_confirm_cancel()'s. */
function fleet_confirm_cancel_text(string $result): string {
	return array('reverted' => 'Rolled back: the firewall has its previous configuration.', 'confirmed' => 'The firewall kept the change: check it there.')[$result] ??
	    'The firewall did not answer the rollback; it puts its previous configuration back by itself at the deadline.';
}

/* A box's running configuration, fetched over the tunnel. */
function fleet_backup_fetch(array $box): string {
	list($code, , $raw) = fleet_box_call($box, 'GET', '/api/v1/config/revisions/current');
	if ($code !== 200) {
		throw new RuntimeException("The box answered HTTP {$code} when asked for its configuration.");
	}
	return (string)$raw;
}

/*
 * The firewalls of a "back up these" run go to the backup process in a file, not on its command line (a few
 * thousand node ids do not fit the argument limit). Returns the file's path (0600, in the data folder).
 */
function fleet_backup_nodes_write(array $node_ids): string {
	$path = FLEET_DATA . '/nodes-' . bin2hex(random_bytes(8)) . '.json';
	if (file_put_contents($path, json_encode(array_values($node_ids))) === false) {
		throw new RuntimeException('The list of firewalls could not be written.');
	}
	@chmod($path, 0600);
	return $path;
}

/* The node ids in such a file, which is removed; only a file Fleet wrote in its data folder is read. */
function fleet_backup_nodes_read(string $path): array {
	if (($path === '') || !preg_match('/^nodes-[0-9a-f]{16}\.json$/D', basename($path)) || (dirname($path) !== FLEET_DATA) || !is_file($path)) {
		return array();
	}
	$ids = json_decode((string)file_get_contents($path), true);
	@unlink($path);
	return is_array($ids) ? array_values(array_filter($ids, 'is_string')) : array();
}

/* pure: may an on-change backup of this box be tried now? After failures the wait grows (2, 4, 8, ... minutes, at most 6 hours). */
function fleet_backup_retry_ok(array $box, int $now): bool {
	$fails = (int)($box['backup_fails'] ?? 0);
	return ($fails === 0) || ($now >= (int)($box['backup_try'] ?? 0) + min(6 * 3600, 120 * (2 ** min(12, $fails))));
}

/* Remember how the last on-change backup of a box went: a failure counts and delays the next try, a success clears it. */
function fleet_backup_attempt_record(string $node, bool $ok): void {
	if ($ok) {
		fleet_db()->prepare('UPDATE boxes SET backup_fails = 0, backup_try = 0 WHERE node_id = ? AND backup_fails != 0')->execute(array($node));
		return;
	}
	fleet_db()->prepare('UPDATE boxes SET backup_fails = backup_fails + 1, backup_try = ? WHERE node_id = ?')->execute(array(time(), $node));
}

/*
 * A manual backup of one firewall as an operation (its tile shows "Backing up",
 * and nothing else runs on it meanwhile). Returns 'stored' or what
 * fleet_backup_box() says; throws RuntimeException (busy, or the backup failed).
 */
function fleet_box_backup_now(array $box, string $who): string {
	$op = fleet_op_start_guarded($box['node_id'], 'backup', 'Backing up', $who);
	try {
		list($result) = fleet_backup_box($box, 'manual', $who);
	} catch (RuntimeException $e) {
		fleet_op_set($op, 'failed', 'Backup failed: ' . $e->getMessage());
		fleet_audit($who, 'backup_failed', "{$box['node_id']} ({$box['label']}): " . $e->getMessage());
		throw $e;
	}
	fleet_op_set($op, 'done', ($result === 'stored') ? 'Backed up and checked' : 'No change since the last backup');
	return $result;
}

/* Fetch a box's running configuration over the tunnel and store it. */
function fleet_backup_box(array $box, string $reason, string $who): array {
	return fleet_backup_store($box, fleet_backup_fetch($box), $reason, $who, time());
}


/* pure: the error text of a box's JSON answer. */
function fleet_box_error(int $code, array $json): string {
	/* A validation error names the field; that message says more than the general one. */
	$fields = array_filter((array)($json['error']['details']['fields'] ?? array()), 'is_string');
	$msg = !empty($fields) ? implode(' ', $fields) : (string)($json['error']['message'] ?? '');
	return ($msg !== '') ? $msg : "The box answered HTTP {$code}.";
}

/*
 * Restore a backup onto its box: a safety backup first, then the restore
 * inside a commit-confirm window, then the box must still answer over the
 * tunnel before the controller confirms. Returns the words for the result;
 * a RuntimeException says what went wrong (the box reverts by itself when
 * it was left unconfirmed).
 */
function fleet_backup_restore(array $box, array $row, string $who, ?callable $sleep = null, ?callable $step = null): string {
	fleet_manage_require($box);
	$sleep = $sleep ?? 'sleep';
	/* $step(text, percent): where the restore is, for its operation's progress bar. */
	$step = $step ?? function (string $text, int $percent): void {
	};
	/* Not while Fleet reboots or updates the partner of an HA pair. A partner that is broken is no reason to refuse: the restore may be the repair. */
	$busy = fleet_ha_partner_busy((string)$box['node_id']);
	if ($busy !== null) {
		throw new RuntimeException($busy . '. Wait until that is done.');
	}
	$step('Reading the backup', 5);
	$xml = fleet_backup_read($row);
	if ($xml === null) {
		throw new RuntimeException('FLEET-E802: That backup could not be read. Its file is missing or damaged.');
	}
	$step('Taking a safety backup', 15);
	fleet_backup_box($box, 'safety', $who);
	$step('Asking the firewall for a snapshot', 30);
	$when = date('Y-m-d H:i', (int)$row['time']);
	try {
		$id = fleet_confirm_open($box, 60 * fleet_opt('restore_confirm'), "Fleet: restore of the backup from {$when}", $sleep);
	} catch (RuntimeException $e) {
		throw new RuntimeException('The box could not take a snapshot first: ' . $e->getMessage());
	}
	$step('Sending the configuration', 45);
	try {
		/* 503: busy for a moment and nothing was done. A lost answer is another matter: that restore is never sent twice. */
		for ($try = 1; $try <= 5; $try++) {
			list($code, $json) = fleet_box_call($box, 'POST', '/api/v1/management/restore',
			    array('config' => $xml, 'commit_confirm' => $id, 'description' => "Restored from the Fleet backup of {$when} by {$who}"));
			if ($code !== 503) {
				break;
			}
			$sleep(3);
		}
	} catch (Throwable $e) {
		/*
		 * The answer was lost: the restore may have been applied. It is not confirmed (nothing says it is healthy), so
		 * the firewall puts its snapshot back by itself when the window ends: say that, and where to look.
		 */
		$text = sprintf('FLEET-E310: No answer to the restore (%s). It may have been applied; the firewall goes back to its previous configuration by itself within %d minutes unless you confirm it there.',
		    $e->getMessage(), fleet_opt('restore_confirm'));
		fleet_audit($who, 'restore_failed', "{$box['node_id']} ({$box['label']}): {$text}");
		throw new RuntimeException($text);
	}
	if ($code !== 200) {
		/* Nothing was restored (409 reverted: the window ended before it could be); close the window (the snapshot is the running configuration). */
		fleet_confirm_cancel($box, $id, $sleep);
		fleet_audit($who, 'restore_failed', "{$box['node_id']} ({$box['label']}): " . fleet_box_error($code, $json));
		throw new RuntimeException('The box refused the restore: ' . fleet_box_error($code, $json));
	}
	/* The box reloads its rules; it must still answer before the restore is kept. */
	for ($try = 0; $try < 12; $try++) {
		$step('Checking that the firewall still answers', 60 + 3 * $try);
		$sleep(5);
		list($kept) = fleet_confirm_keep($box, $id);
		if ($kept === 'confirmed') {
			fleet_audit($who, 'restore', "{$box['node_id']} ({$box['label']}): backup of {$when}");
			return "Restored the backup of {$when}. The firewall answered afterwards, so the restore was kept.";
		}
		if ($kept === 'reverted') {
			fleet_audit($who, 'restore_failed', "{$box['node_id']} ({$box['label']}): the restore of {$when} was not confirmed in time; the firewall put its previous configuration back");
			throw new RuntimeException('FLEET-E310: The restore was not confirmed in time, so the firewall put its previous configuration back.');
		}
	}
	fleet_audit($who, 'restore_failed', "{$box['node_id']} ({$box['label']}): no answer after the restore of {$when}; it reverts by itself");
	throw new RuntimeException('FLEET-E310: The firewall did not answer after the restore. It goes back to its previous configuration by itself within ' .
	    fleet_opt('restore_confirm') . ' minutes.');
}

/*
 * A unified diff of two configurations (diff(1) on temporary files that
 * only root can read). Empty when they are the same.
 */
function fleet_backup_diff(string $old, string $new): string {
	$dir = FLEET_DATA . '/tmp';
	if (!is_dir($dir)) {
		@mkdir($dir, 0700, true);
	}
	$a = tempnam($dir, 'diff');
	$b = tempnam($dir, 'diff');
	file_put_contents($a, $old);
	file_put_contents($b, $new);
	$lines = array();
	exec('/usr/bin/diff -u ' . escapeshellarg($a) . ' ' . escapeshellarg($b), $lines);
	@unlink($a);
	@unlink($b);
	/* The two header lines name the temporary files; they mean nothing to the reader. */
	return implode("\n", array_slice($lines, 2));
}

/*
 * Back up many boxes, the backup_parallel setting at a time (each in its own
 * process, so one slow box does not hold up the rest). Returns
 * array(node_id => 'stored' | 'unchanged' | error text).
 */
function fleet_backup_many(array $boxes, string $reason, string $who, ?int $group_op = null): array {
	$results = array();
	/* With a group operation, every firewall gets a task: its tile shows Waiting, Backing up, then the result. */
	$tasks = array();
	foreach ($boxes as $i => $box) {
		if ($group_op === null) {
			continue;
		}
		$busy = fleet_op_running($box['node_id']);
		if ($busy !== null) {
			$tasks[$box['node_id']] = fleet_op_start($box['node_id'], 'backup', 'Skipped: busy (' . lcfirst($busy['text']) . ')', $who, $group_op, 'skipped');
			fleet_op_set($tasks[$box['node_id']], 'skipped', 'Skipped: busy (' . lcfirst($busy['text']) . ')');
			$results[$box['node_id']] = 'skipped';
			unset($boxes[$i]);
			continue;
		}
		$tasks[$box['node_id']] = fleet_op_start($box['node_id'], 'backup', 'Waiting', $who, $group_op, 'queued');
	}
	if ($group_op !== null) {
		fleet_op_group_update($group_op);
		fleet_op_hold($group_op);
	}
	foreach (array_chunk(array_values($boxes), fleet_opt('backup_parallel')) as $chunk) {
		$procs = array();
		foreach ($chunk as $box) {
			/* Cancelled while it waited: it stays skipped. */
			if (isset($tasks[$box['node_id']]) && !fleet_op_claim($tasks[$box['node_id']], 'Backing up')) {
				$results[$box['node_id']] = 'skipped';
				continue;
			}
			$spec = array(1 => array('pipe', 'w'), 2 => array('file', '/dev/null', 'w'));
			$p = proc_open(array('/usr/local/bin/php', '/usr/local/sbin/freesense-fleet-backup', 'one', $box['node_id'], $reason, $who), $spec, $pipes);
			if (is_resource($p)) {
				$procs[$box['node_id']] = array($p, $pipes[1]);
			} else {
				$results[$box['node_id']] = 'The backup could not be started.';
			}
		}
		foreach ($procs as $node_id => list($p, $out)) {
			$results[$node_id] = trim((string)stream_get_contents($out)) ?: 'The backup stopped without an answer.';
			fclose($out);
			proc_close($p);
			if (isset($tasks[$node_id])) {
				$r = $results[$node_id];
				fleet_op_set($tasks[$node_id], in_array($r, array('stored', 'unchanged'), true) ? 'done' : 'failed',
				    ($r === 'stored') ? 'Backed up and checked' : (($r === 'unchanged') ? 'No change since the last backup' : 'Backup failed: ' . $r));
				fleet_op_group_update($group_op);
			}
		}
	}
	if ($group_op !== null) {
		fleet_op_hold($group_op, false);
	}
	return $results;
}
