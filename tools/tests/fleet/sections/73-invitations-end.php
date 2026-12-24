<?php
/* Fleet controller tests: how invitations and join requests end. Loaded by ../run.php (shares its variables). */

$ie = fleet_db();
$ie->exec('DELETE FROM enrollments; DELETE FROM batch_rows; DELETE FROM invitations');
$ie_now = time();
$ie_state = function (string $token) use ($ie): string { return (string)$ie->query("SELECT state FROM invitations WHERE token_id = '{$token}'")->fetchColumn(); };
$ie_ask = function (string $id, string $token, int $when) use ($ie): void {
	$ie->prepare("INSERT INTO enrollments (id, token_id, node_wg_pub, inventory, code, created) VALUES (?, ?, 'p', '{}', '123456', ?)")->execute(array($id, $token, $when));
};

/* Reject uses up the invitation, for every request made with it. */
list(, , $ie_a) = fleet_invite_create('managed', 'Rejected', 86400, 't', 'hq.example.net:8443', $ie_now);
$ie_ask('e-1', $ie_a, $ie_now);
$ie_ask('e-2', $ie_a, $ie_now);
fleet_setting_set('access_invites', json_encode(array($ie_a => array('ip' => '203.0.113.9', 'label' => 'x', 'expires' => $ie_now + 86400))));
fleet_enroll_decide('e-1', false, 't', $ie_now);
check(($ie_state($ie_a) === 'revoked') && ($ie->query("SELECT state FROM enrollments WHERE id = 'e-2'")->fetchColumn() === 'rejected'), 'rejecting a firewall uses up its invitation');
check(!isset(fleet_access_allowed_now($ie_now)['203.0.113.9']), 'the address allowed for an invitation goes with it');

/* An old request is not approved, and stops waiting. */
list($ie_l, , $ie_b) = fleet_invite_create('managed', 'Late', 86400, 't', 'hq.example.net:8443', $ie_now);
$ie_ask('e-3', $ie_b, $ie_now - FLEET_ENROLL_PENDING_TTL - 1);
$ie_ask('e-4', $ie_b, $ie_now);
check(!fleet_enroll_decide('e-3', true, 't', $ie_now), 'a request from a firewall that gave up cannot be approved');
fleet_enroll_expire($ie_now);
check(($ie->query("SELECT group_concat(state) FROM (SELECT state FROM enrollments WHERE id IN ('e-3', 'e-4') ORDER BY id)")->fetchColumn() === 'expired,pending') &&
    (fleet_enroll_handle('GET', '/fleet/join/status/e-3', 'x', array(), '', $ie_now, array())[0] !== 200), 'and leaves the list by itself');

/* An expired invitation gives its name back. */
$ie->exec("INSERT INTO fleet_groups (id, name, created) VALUES (9002, 'ie-group', 1)");
fleet_invite_set_name($ie_b, 9002, '', '', 'shop-fw01', 't');
$ie->exec("UPDATE invitations SET expires = {$ie_now} - 10 WHERE token_id = '{$ie_b}'");
list(, , $ie_c) = fleet_invite_create('managed', 'Next', 86400, 't', 'hq.example.net:8443', $ie_now);
check((fleet_invite_set_name($ie_c, 9002, '', '', 'shop-fw01', 't')[0] === 'shop-fw01') && ($ie_state($ie_b) === 'expired'), 'the name an expired invitation held can be given again');

/* New key: everything but the link and key stays. */
$ie->exec("UPDATE invitations SET bind_serial = 'SN1', auto_approve = 1, batch_id = 7 WHERE token_id = '{$ie_c}'");
$ie->exec("INSERT INTO batch_rows (batch_id, n, site, label, hostname, domain, serial, instance_id, token_id) VALUES (7, 1, '', 'Next', 'shop-fw01', '', 'SN1', '', '{$ie_c}')");
fleet_setting_set('access_invites', json_encode(array($ie_c => array('ip' => '203.0.113.10', 'label' => 'Next', 'expires' => $ie_now + 86400))));
list($ie_new, $ie_label, $ie_name) = fleet_invite_reissue($ie_c, 't', 'hq.example.net:8443', $ie_now);
$ie_row = $ie->query("SELECT * FROM invitations WHERE token_id = '{$ie_new[2]}'")->fetch();
check(($ie_state($ie_c) === 'revoked') && ($ie_row['state'] === 'open') && ($ie_row['bind_serial'] === 'SN1') && ((int)$ie_row['auto_approve'] === 1) && ((int)$ie_row['batch_id'] === 7) &&
    ($ie_row['hostname'] === 'shop-fw01') && ($ie->query('SELECT token_id FROM batch_rows')->fetchColumn() === $ie_new[2]) && ($ie_label === 'Next') && ($ie_name[0] === 'shop-fw01'),
    'a new key keeps the name, the serial it is bound to and the Factory row');
check(array_keys(fleet_access_json('access_invites')) === array($ie_new[2]), 'and the address, for the new invitation only');

/* Two firewalls with the same name are both on the allowed list. */
check(array_keys(fleet_access_allowed(fleet_access_from(array('tunnel' => 'list')), array(array('Router', '198.51.100.1'), array('Router', '198.51.100.2')), array(), array(), $ie_now)) === array('198.51.100.1', '198.51.100.2'),
    'two firewalls with the same name are both allowed');
fleet_setting_set('access_invites', '{}');
$ie->exec('DELETE FROM enrollments; DELETE FROM batch_rows; DELETE FROM invitations; DELETE FROM fleet_groups WHERE id = 9002');
