<?php
/*
 * fleet_enroll.inc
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
 * The controller side of joining: invitations, and the four requests of the
 * enrollment endpoint (begin, enroll, status, complete). The proofs come from
 * the System's fleet_join.inc, so both sides run the same code.
 *
 * An invitation is a token id, a token secret (only its hash is kept) and a
 * join key (only the derived key material is kept, encrypted). A wrong token
 * secret is a plain 401 and never counts against the invitation, so someone
 * without the link cannot burn it; five wrong proofs burn it (E104).
 */

require_once('fleet_join.inc');
require_once('fleet/fleet_store.inc');
require_once('fleet/fleet_conn.inc');

define('FLEET_INVITE_TTL_MAX', 30 * 86400);
define('FLEET_CHALLENGE_TTL', 300);
define('FLEET_ENROLL_PENDING_TTL', 3600);
define('FLEET_FIRST_HOST', 16);
/* How an invited firewall reaches the controller after joining; the letter is its mark in the join link. */
define('FLEET_INVITE_METHODS', array('tunnel' => 't', 'tailscale' => 's', 'direct' => 'd'));
/* Sealing of the Tailscale key in a join link: as System's fleet_seed.inc seals keys (AES-256-GCM, PBKDF2). */
define('FLEET_INVITE_SEAL_AAD', 'FreeSense-Fleet-Seed-v1');
define('FLEET_INVITE_SEAL_ROUNDS', 200000);

/* pure: a label an admin typed for an invitation or box. */
function fleet_valid_label(string $label): bool {
	return ($label !== '') && (strlen($label) <= 80) && !preg_match('/[\x00-\x1f\x7f<>]/', $label);
}

/* pure: base64url without padding. */
function fleet_b64u(string $raw): string {
	return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

/*
 * pure: a Tailscale key sealed to the join key's data (fleet_join_key_normalize),
 * as it travels in a join link: base64url(salt 16 | nonce 12 | tag 16 | data).
 * The firewall unseals it with the key the admin types anyway. $salt and
 * $nonce only for test vectors.
 */
function fleet_invite_ts_seal(string $tskey, string $key_data, ?string $salt = null, ?string $nonce = null): string {
	$salt = $salt ?? random_bytes(16);
	$nonce = $nonce ?? random_bytes(12);
	$tag = '';
	$data = openssl_encrypt($tskey, 'aes-256-gcm', hash_pbkdf2('sha256', $key_data, $salt, FLEET_INVITE_SEAL_ROUNDS, 32, true), OPENSSL_RAW_DATA, $nonce, $tag,
	    FLEET_INVITE_SEAL_AAD, 16);
	return fleet_b64u($salt . $nonce . $tag . (string)$data);
}

/* pure: the reverse; null for a wrong key or a damaged blob. */
function fleet_invite_ts_open(string $blob, string $key_data): ?string {
	$raw = base64_decode(strtr($blob, '-_', '+/'), true);
	if (($raw === false) || (strlen($raw) <= 44)) {
		return null;
	}
	$out = openssl_decrypt(substr($raw, 44), 'aes-256-gcm', hash_pbkdf2('sha256', $key_data, substr($raw, 0, 16), FLEET_INVITE_SEAL_ROUNDS, 32, true),
	    OPENSSL_RAW_DATA, substr($raw, 16, 12), substr($raw, 28, 16), FLEET_INVITE_SEAL_AAD);
	return ($out === false) ? null : $out;
}

/*
 * pure: a join link:
 *   https://<authority>/fleet/join#<token 12 hex>.<secret 43 b64url>.<cert 64 hex>.<t|s|d>[.<sealed Tailscale key>]
 */
function fleet_invite_link_build(string $authority, string $token_id, string $secret, string $cert, string $method, string $ts = ''): string {
	$m = FLEET_INVITE_METHODS[$method] ?? 't';
	return "https://{$authority}/fleet/join#{$token_id}.{$secret}." . strtolower($cert) . ".{$m}" . ((($m === 's') && ($ts !== '')) ? ".{$ts}" : '');
}

/* pure: parse a join link: array(authority, host, port, token_id, token_secret, cert_sha256, method, ts), or null. */
function fleet_invite_link_parse(string $link): ?array {
	if (!preg_match('~^https://([^/#?\s]+)/fleet/join#([0-9a-f]{12})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})\.([tsd])(?:\.([A-Za-z0-9_-]{60,600}))?$~D', trim($link), $m) ||
	    !fleet_join_valid_authority($m[1]) || ((($m[6] ?? '') !== '') && ($m[5] !== 's'))) {
		return null;
	}
	preg_match('/^(\[[^\]]+\]|[^:]+)(?::([0-9]+))?$/D', $m[1], $a);
	return array('authority' => $m[1], 'host' => trim($a[1], '[]'), 'port' => (int)($a[2] ?? 443), 'token_id' => $m[2], 'token_secret' => $m[3],
	    'cert_sha256' => $m[4], 'method' => array_flip(FLEET_INVITE_METHODS)[$m[5]], 'ts' => (string)($m[6] ?? ''));
}

/*
 * pure: the way to recommend for a new firewall. Tailscale when this
 * controller is ready in a tailnet and has a Tailscale connection point (no
 * public port needed); else the Fleet tunnel over a point firewalls reach
 * over the internet; Direct only when an internal point is all there is.
 */
function fleet_invite_recommend(bool $ts_ready, bool $internet, bool $internal): string {
	if ($ts_ready) {
		return 'tailscale';
	}
	return (!$internet && $internal) ? 'direct' : 'tunnel';
}

/* pure: what the admin pastes into System > Fleet > Add to fleet (link and key in one). */
function fleet_invite_paste(string $link, string $key): string {
	return "FreeSense Fleet invitation\n{$link}\nKey: {$key}";
}

/*
 * Create an invitation. Returns array(link, key as shown, token_id, expires,
 * Tailscale key or null). The key is shown once and never stored. $method:
 * tunnel, tailscale or direct ($iface: the controller's interface a direct
 * path uses). $mint(token_id) makes the one-time Tailscale key; with
 * $ts_in_link it travels sealed in the link (one paste joins), else the
 * caller delivers it (Deployment Factory seeds).
 */
function fleet_invite_create(string $role, string $label, int $ttl, string $who, string $authority, int $now, string $method = 'tunnel', ?callable $mint = null,
    string $iface = '', bool $ts_in_link = true): array {
	if (!in_array($role, array('monitor', 'managed'), true)) {
		throw new InvalidArgumentException('Choose monitor or managed.');
	}
	if (!fleet_valid_label($label)) {
		throw new InvalidArgumentException('Give the box a label of up to 80 characters.');
	}
	if (($ttl < 3600) || ($ttl > FLEET_INVITE_TTL_MAX)) {
		throw new InvalidArgumentException('An invitation lasts from 1 hour to 30 days.');
	}
	if (!fleet_join_valid_authority($authority)) {
		throw new InvalidArgumentException('Set the address boxes use to reach this controller (host name or IP and port).');
	}
	if (!isset(FLEET_INVITE_METHODS[$method])) {
		throw new InvalidArgumentException('Choose how the firewall connects: the Fleet tunnel, Tailscale or direct.');
	}
	if (($method === 'direct') && !fleet_conn_iface_ok($iface)) {
		throw new InvalidArgumentException('Choose the interface the controller reaches the firewall on.');
	}
	$cert = fleet_cert_fingerprint(fleet_tls_pem());
	$token_id = bin2hex(random_bytes(6));
	$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	list($shown, $key_data) = fleet_join_key_generate();
	fleet_db()->prepare('INSERT INTO invitations (token_id, secret_hash, okm, role, label, created, expires, created_by, via, via_iface) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
	    ->execute(array($token_id, hash('sha256', $secret), fleet_seal(fleet_join_okm($key_data, $cert), fleet_master_key()), $role, $label,
	    $now, $now + $ttl, $who, $method, ($method === 'direct') ? $iface : ''));
	$tskey = null;
	if (($method === 'tailscale') && ($mint !== null)) {
		try {
			$tskey = (string)$mint($token_id);
		} catch (RuntimeException $e) {
			fleet_invite_revoke($token_id, $who);
			throw new InvalidArgumentException($e->getMessage());
		}
	}
	fleet_audit($who, 'invite', "{$token_id} {$role} \"{$label}\" ({$method})");
	$ts = (($tskey !== null) && $ts_in_link) ? fleet_invite_ts_seal($tskey, $key_data) : '';
	return array(fleet_invite_link_build($authority, $token_id, $secret, $cert, $method, $ts), $shown, $token_id, $now + $ttl, $tskey);
}

/* Invitations whose time is over are closed, so the names they hold are free again. */
function fleet_invites_expire(int $now): void {
	fleet_db()->prepare("UPDATE invitations SET state = 'expired' WHERE state = 'open' AND expires < ?")->execute(array($now));
}

/*
 * A new link and key for an open invitation with everything else as it was: access, name, group, the serial it is
 * bound to, its Deployment Factory row, its expected address and its length. The old one stops working once the new one
 * exists. $authority: how the firewall reaches this controller. Returns array(fleet_invite_create()'s answer, label, name).
 */
function fleet_invite_reissue(string $token_id, string $who, string $authority, int $now): array {
	$q = fleet_db()->prepare("SELECT * FROM invitations WHERE token_id = ? AND state = 'open'");
	$q->execute(array($token_id));
	$old = $q->fetch();
	if (!is_array($old)) {
		throw new InvalidArgumentException('That invitation is not open any more.');
	}
	$ttl = max(3600, min(FLEET_INVITE_TTL_MAX, (int)$old['expires'] - (int)$old['created']));
	$new = fleet_invite_create((string)$old['role'], (string)$old['label'], $ttl, $who, $authority, $now, (string)($old['via'] ?: 'tunnel'),
	    function (string $tid) use ($old, $ttl, $who) { return fleet_ts_authkey_mint((string)$old['label'], $ttl, $who, $tid); }, (string)$old['via_iface']);
	$address = (string)(fleet_access_json('access_invites')[$token_id]['ip'] ?? '');
	fleet_transaction(function () use ($old, $new): void {
		fleet_db()->prepare("UPDATE invitations SET state = 'revoked' WHERE token_id = ?")->execute(array($old['token_id']));
		fleet_db()->prepare('UPDATE invitations SET group_id = ?, hostname = ?, domain = ?, bind_serial = ?, bind_instance = ?, auto_approve = ?, batch_id = ? WHERE token_id = ?')
		    ->execute(array($old['group_id'], $old['hostname'], $old['domain'], $old['bind_serial'], $old['bind_instance'], $old['auto_approve'], $old['batch_id'], $new[2]));
		fleet_db()->prepare('UPDATE batch_rows SET token_id = ? WHERE token_id = ?')->execute(array($new[2], $old['token_id']));
	});
	fleet_invite_over($old, $who);
	if ($address !== '') {
		fleet_access_invite_ip($new[2], $address, (string)$old['label'], $new[3]);
	}
	fleet_audit($who, 'revoke', "{$old['token_id']} (replaced by {$new[2]})");
	return array($new, (string)$old['label'], array((string)$old['hostname'], (string)$old['domain']));
}

/* What goes with an invitation that no longer works: its one-time Tailscale key and the address that was allowed for it. */
function fleet_invite_over(array $inv, string $who): void {
	if (((string)($inv['ts_key_id'] ?? '') !== '') && function_exists('fleet_ts_authkey_delete')) {
		fleet_ts_authkey_delete((string)$inv['ts_key_id'], $who);
	}
	if (function_exists('fleet_access_invite_forget')) {
		fleet_access_invite_forget((string)$inv['token_id']);
	}
}

function fleet_invite_revoke(string $token_id, string $who): bool {
	$st = fleet_db()->prepare("UPDATE invitations SET state = 'revoked' WHERE token_id = ? AND state = 'open'");
	$st->execute(array($token_id));
	if ($st->rowCount() > 0) {
		fleet_audit($who, 'revoke', $token_id);
		$inv = fleet_db()->prepare('SELECT token_id, ts_key_id FROM invitations WHERE token_id = ?');
		$inv->execute(array($token_id));
		fleet_invite_over($inv->fetch(), $who);
		return true;
	}
	return false;
}

/* pure: does what a firewall reports match what its invitation is bound to? (Nothing bound: yes.) */
function fleet_enroll_binding_ok(string $serial, string $instance, array $inventory): bool {
	if (($serial === '') && ($instance === '')) {
		return true;
	}
	return (($serial !== '') && hash_equals($serial, (string)($inventory['serial'] ?? ''))) ||
	    (($instance !== '') && hash_equals($instance, (string)($inventory['instance_id'] ?? '')));
}

/* pure: what a firewall reports about itself, bounded: scalar values only, at most 24 short entries, no control characters. */
function fleet_enroll_inventory_clean($inventory): array {
	$out = array();
	foreach ((is_array($inventory) ? $inventory : array()) as $k => $v) {
		if (count($out) >= 24) {
			break;
		}
		if (!is_string($k) || !preg_match('/^[a-z0-9_]{1,32}$/D', $k) || !is_scalar($v)) {
			continue;
		}
		$out[$k] = substr(preg_replace('/[\x00-\x1f\x7f]/', '', (string)$v), 0, 200);
	}
	return $out;
}

/* pure: a JSON error answer in the form the join client maps to FLEET codes. */
function fleet_enroll_error(int $status, string $code, string $message): array {
	return array($status, array('error' => array('code' => $code, 'message' => $message)));
}

/* The invitation a request may use: the token secret must match; 401 otherwise. */
function fleet_enroll_invitation(string $token_id, string $bearer, int $now): array {
	$st = fleet_db()->prepare('SELECT * FROM invitations WHERE token_id = ?');
	$st->execute(array($token_id));
	$inv = $st->fetch();
	if (!$inv || !hash_equals((string)$inv['secret_hash'], hash('sha256', $bearer))) {
		throw new FleetEnrollReply(fleet_enroll_error(401, 'unauthorized', 'Unknown invitation.'));
	}
	if ($inv['state'] === 'burned') {
		throw new FleetEnrollReply(fleet_enroll_error(410, 'invitation_burned', 'Too many wrong keys: this invitation is no longer valid.'));
	}
	if (($inv['state'] !== 'open') || ((int)$inv['expires'] < $now)) {
		throw new FleetEnrollReply(fleet_enroll_error(410, 'token_expired', 'The invitation has expired, was used or was revoked.'));
	}
	return $inv;
}

class FleetEnrollReply extends Exception {
	public $reply;

	public function __construct(array $reply) {
		parent::__construct('reply');
		$this->reply = $reply;
	}
}

/*
 * Handle one enrollment request. $ctx: controller_wg_pub (32 raw bytes),
 * endpoint ("host:port" of the controller's WireGuard), on_joined(box) to add
 * the peer. Returns array(HTTP status, JSON body).
 */
function fleet_enroll_handle(string $method, string $path, string $bearer, array $body, string $ip, int $now, array $ctx): array {
	try {
		if (($method === 'POST') && ($path === '/fleet/join/begin')) {
			$inv = fleet_enroll_invitation((string)($body['token_id'] ?? ''), $bearer, $now);
			$challenge = random_bytes(32);
			fleet_db()->prepare('UPDATE invitations SET challenge = ?, challenge_time = ? WHERE token_id = ?')
			    ->execute(array(base64_encode($challenge), $now, $inv['token_id']));
			return array(200, array('challenge' => base64_encode($challenge), 'controller_wg_pub' => base64_encode($ctx['controller_wg_pub']),
			    'time' => $now, 'role' => $inv['role']));
		}
		if (($method === 'POST') && ($path === '/fleet/join/enroll')) {
			return fleet_enroll_enroll($body, $bearer, $ip, $now, $ctx);
		}
		if (($method === 'GET') && preg_match('#^/fleet/join/status/(e-[0-9a-z]{16,40})$#D', $path, $m)) {
			$e = fleet_enroll_get($m[1], $bearer, $now);
			if (($e['state'] === 'expired') || (($e['state'] === 'pending') && ((int)$e['created'] + FLEET_ENROLL_PENDING_TTL < $now))) {
				return fleet_enroll_error(410, 'token_expired', 'Nobody approved this box in time.');
			}
			return array(200, array('state' => $e['state']));
		}
		if (($method === 'POST') && ($path === '/fleet/join/complete')) {
			return fleet_enroll_complete($body, $bearer, $now, $ctx);
		}
		if (($method === 'POST') && ($path === '/fleet/join/abort')) {
			return fleet_enroll_abort($body, $bearer, $ctx);
		}
		return fleet_enroll_error(404, 'not_found', 'No such enrollment request.');
	} catch (FleetEnrollReply $r) {
		return $r->reply;
	}
}

function fleet_enroll_enroll(array $body, string $bearer, string $ip, int $now, array $ctx): array {
	$inv = fleet_enroll_invitation((string)($body['token_id'] ?? ''), $bearer, $now);
	$challenge = base64_decode((string)$inv['challenge'], true);
	$nonce = base64_decode((string)($body['nonce'] ?? ''), true);
	$node_pub = base64_decode((string)($body['node_wg_pub'] ?? ''), true);
	if (($challenge === false) || ((int)$inv['challenge_time'] + FLEET_CHALLENGE_TTL < $now)) {
		return fleet_enroll_error(409, 'no_challenge', 'Start again: the challenge expired.');
	}
	if (($nonce === false) || (strlen($nonce) !== 32) || ($node_pub === false) || (strlen($node_pub) !== 32)) {
		return fleet_enroll_error(400, 'invalid_request', 'nonce and node_wg_pub must be 32 bytes, base64.');
	}
	/* A challenge is used once, right or wrong. */
	fleet_db()->prepare('UPDATE invitations SET challenge = NULL WHERE token_id = ?')->execute(array($inv['token_id']));
	$okm = fleet_unseal((string)$inv['okm'], fleet_master_key());
	$cert = fleet_cert_fingerprint(fleet_tls_pem());
	$want = fleet_join_proof((string)$okm, $challenge, $nonce, $inv['token_id'], $node_pub, $cert);
	if (($okm === null) || !hash_equals($want, (string)($body['proof'] ?? ''))) {
		$failures = (int)$inv['failures'] + 1;
		$burned = $failures >= fleet_opt('invite_failures');
		fleet_db()->prepare('UPDATE invitations SET failures = ?, state = ? WHERE token_id = ?')
		    ->execute(array($failures, $burned ? 'burned' : 'open', $inv['token_id']));
		fleet_audit('enrollment', $burned ? 'burned' : 'bad_proof', "{$inv['token_id']} from {$ip} ({$failures})");
		if ($burned) {
			fleet_invite_over($inv, 'enrollment');
		}
		return $burned ? fleet_enroll_error(410, 'invitation_burned', 'Too many wrong keys: this invitation is no longer valid.') :
		    fleet_enroll_error(403, 'bad_proof', 'The join key is wrong.');
	}
	$inventory = fleet_enroll_inventory_clean($body['inventory'] ?? null);
	$bound = ((string)($inv['bind_serial'] ?? '') !== '') || ((string)($inv['bind_instance'] ?? '') !== '');
	if (!fleet_enroll_binding_ok((string)($inv['bind_serial'] ?? ''), (string)($inv['bind_instance'] ?? ''), $inventory)) {
		fleet_audit('enrollment', 'binding_mismatch', "{$inv['token_id']} from {$ip}: serial \"" . (string)($inventory['serial'] ?? '') . '"');
		return fleet_enroll_error(403, 'binding_mismatch', 'This invitation is for another firewall (serial or instance id).');
	}
	$id = 'e-' . bin2hex(random_bytes(10));
	$code = fleet_join_code($node_pub, $ctx['controller_wg_pub'], $challenge, $nonce);
	fleet_db()->prepare('INSERT INTO enrollments (id, token_id, node_wg_pub, inventory, code, created, source_ip) VALUES (?, ?, ?, ?, ?, ?, ?)')
	    ->execute(array($id, $inv['token_id'], base64_encode($node_pub), json_encode($inventory), $code, $now, $ip));
	fleet_audit('enrollment', 'pending', "{$id} for {$inv['token_id']} from {$ip}, code {$code}");
	/* A Factory invitation bound to this firewall's serial or instance id may be approved at once. */
	if ($bound && !empty($inv['auto_approve'])) {
		fleet_enroll_decide($id, true, 'factory (bound to this firewall)', $now);
	}
	return array(200, array('enrollment_id' => $id));
}

function fleet_enroll_get(string $id, string $bearer, int $now): array {
	$st = fleet_db()->prepare('SELECT e.*, i.secret_hash, i.role, i.label FROM enrollments e JOIN invitations i ON i.token_id = e.token_id WHERE e.id = ?');
	$st->execute(array($id));
	$e = $st->fetch();
	if (!$e || !hash_equals((string)$e['secret_hash'], hash('sha256', $bearer))) {
		throw new FleetEnrollReply(fleet_enroll_error(401, 'unauthorized', 'Unknown enrollment.'));
	}
	return $e;
}

/*
 * The firewall gave up (its join failed part-way and was undone): the request stops waiting; the invitation
 * stays open for another try. When the controller had recorded the firewall already but never heard from it
 * (the answer to the completion got lost), it is taken out again and the invitation is opened again. One that has
 * answered a check really joined: it stays.
 */
function fleet_enroll_abort(array $body, string $bearer, array $ctx = array()): array {
	$e = fleet_enroll_get((string)($body['enrollment_id'] ?? ''), $bearer, time());
	if ($e['state'] === 'joined') {
		$box = fleet_transaction(function () use ($e): ?array {
			$q = fleet_db()->prepare('SELECT b.* FROM boxes b JOIN invitations i ON i.node_id = b.node_id WHERE i.token_id = ? AND b.wg_pub = ? AND b.last_seen IS NULL');
			$q->execute(array($e['token_id'], $e['node_wg_pub']));
			$box = $q->fetch();
			if (!is_array($box)) {
				return null;
			}
			$q = fleet_db()->prepare('SELECT okm FROM invitations WHERE token_id = ?');
			$q->execute(array($e['token_id']));
			$okm = (string)$q->fetchColumn();
			fleet_box_forget((string)$box['node_id']);
			fleet_db()->prepare("UPDATE enrollments SET state = 'aborted', decided_by = 'firewall', decided = ? WHERE id = ?")->execute(array(time(), $e['id']));
			/* Its key material is still there: it is only cleared by the first answer to a check. */
			fleet_db()->prepare("UPDATE invitations SET state = 'open', node_id = NULL, challenge = NULL, okm = ? WHERE token_id = ?")->execute(array($okm, $e['token_id']));
			return $box;
		});
		if ($box === null) {
			return array(200, array('state' => 'joined'));
		}
		if (isset($ctx['on_left'])) {
			$ctx['on_left']($box);
		}
		fleet_audit('enrollment', 'aborted', "{$e['id']}: the firewall undid its join before it was ever reached; its invitation is open again");
		return array(200, array('state' => 'aborted'));
	}
	if (in_array($e['state'], array('pending', 'approved'), true)) {
		fleet_db()->prepare("UPDATE enrollments SET state = 'aborted', decided_by = 'firewall', decided = ? WHERE id = ? AND state IN ('pending', 'approved')")->execute(array(time(), $e['id']));
		fleet_audit('enrollment', 'aborted', "{$e['id']}: the firewall gave up and undid its join");
	}
	return array(200, array('state' => 'aborted'));
}

/* Requests nobody decided in time stop waiting: the firewall gave up long ago. */
function fleet_enroll_expire(int $now): void {
	fleet_db()->prepare("UPDATE enrollments SET state = 'expired' WHERE state = 'pending' AND created < ?")->execute(array($now - FLEET_ENROLL_PENDING_TTL));
}

/*
 * An admin approves or rejects a pending box (after comparing the code). Rejecting also uses up the invitation (and
 * any other request made with it): somebody has its link and key who should not. false: it is not waiting any more.
 */
function fleet_enroll_decide(string $id, bool $approve, string $who, int $now): bool {
	$st = fleet_db()->prepare("UPDATE enrollments SET state = ?, decided_by = ?, decided = ? WHERE id = ? AND state = 'pending' AND created >= ?");
	$st->execute(array($approve ? 'approved' : 'rejected', $who, $now, $id, $now - FLEET_ENROLL_PENDING_TTL));
	if ($st->rowCount() === 0) {
		return false;
	}
	fleet_audit($who, $approve ? 'approve' : 'reject', $id);
	if (!$approve) {
		$q = fleet_db()->prepare('SELECT token_id FROM enrollments WHERE id = ?');
		$q->execute(array($id));
		$token = (string)$q->fetchColumn();
		fleet_db()->prepare("UPDATE enrollments SET state = 'rejected', decided_by = ?, decided = ? WHERE token_id = ? AND state = 'pending'")->execute(array($who, $now, $token));
		fleet_invite_revoke($token, $who);
	}
	return true;
}

/*
 * The firewall finishes its join. It repeats this request for some minutes while it gets no answer, so two can arrive at
 * once: everything is decided under one write lock, and every repeat gets the same answer.
 */
function fleet_enroll_complete(array $body, string $bearer, int $now, array $ctx): array {
	$box = null;
	$reply = fleet_transaction(function () use ($body, $bearer, $now, $ctx, &$box): array {
		return fleet_enroll_complete_locked($body, $bearer, $now, $ctx, $box);
	});
	if ($box !== null) {
		$ctx['on_joined']($box);
	}
	return $reply;
}

/* Under the write lock; $box is set to the firewall whose tunnel peer is to be added. */
function fleet_enroll_complete_locked(array $body, string $bearer, int $now, array $ctx, ?array &$box): array {
	$e = fleet_enroll_get((string)($body['enrollment_id'] ?? ''), $bearer, $now);
	$api_key = (string)($body['api_key'] ?? '');
	if ($e['state'] === 'joined') {
		/* A retry after a lost answer: the same key gets the same answer; anyone else gets nothing. */
		$st = fleet_db()->prepare('SELECT i.*, b.node_id AS bnode, b.api_key AS bkey, b.overlay AS boverlay, b.role AS brole, b.wg_pub AS bwg, b.last_seen AS bseen FROM invitations i JOIN boxes b ON b.node_id = i.node_id WHERE i.token_id = ?');
		$st->execute(array($e['token_id']));
		$row = $st->fetch();
		if (!$row || ($api_key === '') || !hash_equals((string)fleet_unseal((string)$row['bkey'], fleet_master_key()), $api_key)) {
			return fleet_enroll_error(403, 'bad_proof', 'The completion proof is wrong.');
		}
		$known = array('node_id' => $row['bnode'], 'overlay' => $row['boverlay'], 'role' => $row['brole'], 'wg_pub' => $row['bwg']);
		/* Adding its peer again does no harm, and helps when the first request died before it got there. */
		$box = ($row['bseen'] === null) ? $known : null;
		return array(200, fleet_enroll_joined_reply($row, $known, $ctx));
	}
	if ($e['state'] !== 'approved') {
		return fleet_enroll_error(409, 'not_approved', 'This box has not been approved.');
	}
	$cert = strtolower((string)($body['node_cert_sha256'] ?? ''));
	$inv = fleet_enroll_invitation((string)$e['token_id'], $bearer, $now);
	$okm = (string)fleet_unseal((string)$inv['okm'], fleet_master_key());
	if (!preg_match('/^fsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/D', $api_key) || !preg_match('/^[0-9a-f]{64}$/D', $cert) ||
	    !hash_equals(fleet_join_complete_proof($okm, $e['id'], $api_key), (string)($body['proof'] ?? ''))) {
		return fleet_enroll_error(403, 'bad_proof', 'The completion proof is wrong.');
	}
	$db = fleet_db();
	/* A tunnel address is never given out twice, also not after its firewall was removed. */
	$host = max(FLEET_FIRST_HOST, (int)$db->query('SELECT COALESCE(MAX(host_no), 0) + 1 FROM boxes')->fetchColumn(), (int)fleet_setting('host_next', '0'));
	fleet_setting_set('host_next', (string)($host + 1));
	$prefix = (string)fleet_setting('overlay_prefix');
	$node_id = 'node-' . bin2hex(random_bytes(8));
	$inventory = json_decode((string)$e['inventory'], true) ?: array();
	$box = array('node_id' => $node_id, 'name' => (string)($inventory['hostname'] ?? $inv['label']), 'label' => $inv['label'],
	    'host_no' => $host, 'overlay' => fleet_overlay_host($prefix, $host), 'wg_pub' => $e['node_wg_pub'], 'role' => $inv['role']);
	$db->prepare('INSERT INTO boxes (node_id, name, label, host_no, overlay, wg_pub, api_key, cert_sha256, role, joined, via) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
	    ->execute(array($node_id, $box['name'], $box['label'], $host, $box['overlay'], $box['wg_pub'], fleet_seal($api_key, fleet_master_key()),
	    $cert, $box['role'], $now, (string)($inv['via'] ?? '')));
	/* The key material stays until the firewall answers its first check: until then its join can still be undone (fleet_enroll_abort()). */
	$db->prepare("UPDATE invitations SET state = 'used', node_id = ? WHERE token_id = ?")->execute(array($node_id, $inv['token_id']));
	/* The invitation's naming group: the firewall joins it and takes its name. */
	if ((int)($inv['group_id'] ?? 0) > 0) {
		$db->prepare('INSERT OR IGNORE INTO box_groups (node_id, group_id) VALUES (?, ?)')->execute(array($node_id, (int)$inv['group_id']));
	}
	if ((string)($inv['hostname'] ?? '') !== '') {
		$db->prepare('UPDATE boxes SET name = ? WHERE node_id = ?')->execute(array($inv['hostname'] . ((($inv['domain'] ?? '') !== '') ? '.' . $inv['domain'] : ''), $node_id));
	}
	/* Invited over Tailscale or direct: the API moves to that path by itself once the firewall answers there; the tunnel stays as the fallback. */
	if (($inv['via'] ?? '') === 'tailscale') {
		$db->prepare("UPDATE boxes SET conn_method = 'tailscale', conn_iface = 'tailscale', conn_auto = 1 WHERE node_id = ?")->execute(array($node_id));
	} elseif ((($inv['via'] ?? '') === 'direct') && fleet_conn_iface_ok((string)($inv['via_iface'] ?? ''))) {
		$db->prepare("UPDATE boxes SET conn_method = 'direct', conn_iface = ?, conn_auto = 1 WHERE node_id = ?")->execute(array($inv['via_iface'], $node_id));
	}
	$db->prepare("UPDATE enrollments SET state = 'joined' WHERE id = ?")->execute(array($e['id']));
	fleet_audit('enrollment', 'joined', "{$node_id} ({$box['label']}) at {$box['overlay']}");
	return array(200, fleet_enroll_joined_reply($inv, $box, $ctx));
}

/* The answer to a completed enrollment (also what a retry gets). */
function fleet_enroll_joined_reply(array $inv, array $box, array $ctx): array {
	/* Over Tailscale the tunnel's endpoint is the controller's tailnet address: no public port at all. */
	$endpoint = $ctx['endpoint'];
	if ((($inv['via'] ?? '') === 'tailscale') && isset($ctx['ts_address']) && ($ctx['ts_address'] !== null)) {
		$endpoint = $ctx['ts_address'] . substr($endpoint, (int)strrpos($endpoint, ':'));
	}
	return array('node_id' => $box['node_id'], 'signing_key' => fleet_signing_public(), 'method' => 'wireguard',
	    'overlay_address' => $box['overlay'], 'role' => $box['role'], 'hostname' => (string)($inv['hostname'] ?? ''), 'domain' => (string)($inv['domain'] ?? ''),
	    'peers' => array(array('public_key' => base64_encode($ctx['controller_wg_pub']), 'endpoint' => $endpoint,
	    'allowed_ips' => array(fleet_overlay_host((string)fleet_setting('overlay_prefix'), 1) . '/128'))));
}
