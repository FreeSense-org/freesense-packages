<?php
/* Fleet controller tests: NOC screens. Loaded by ../run.php (shares its variables). */

list($kn, $kp) = fleet_kiosk_networks("10.20.0.15\n10.20.5.0/24, fd00::/64");
check($kp === null && $kn === array('10.20.0.15/32', '10.20.5.0/24', 'fd00::/64'), 'screen networks: addresses become /32 or /128, lists split on lines and commas');
check(fleet_kiosk_networks('0.0.0.0/0')[1] !== null && fleet_kiosk_networks('')[1] !== null && fleet_kiosk_networks('10.0.0.0/33')[1] !== null && fleet_kiosk_networks('kiosk')[1] !== null,
    'screen networks: everywhere, nothing, a bad prefix and text are refused');
check(fleet_kiosk_ip_allowed('10.20.5.77', $kn) && fleet_kiosk_ip_allowed('10.20.0.15', $kn) && !fleet_kiosk_ip_allowed('10.20.0.16', $kn) && !fleet_kiosk_ip_allowed('10.20.6.1', $kn) &&
    fleet_kiosk_ip_allowed('fd00::1234', $kn) && !fleet_kiosk_ip_allowed('fd01::1', $kn) && !fleet_kiosk_ip_allowed('junk', $kn) &&
    fleet_kiosk_ip_allowed('192.168.1.130', array('192.168.1.128/25')) && !fleet_kiosk_ip_allowed('192.168.1.127', array('192.168.1.128/25')), 'a screen works only from its networks');
$kdata = array('headline' => 'x', 'total' => 2, 'counts' => array('online' => 1, 'offline' => 1), 'checked' => 1, 'now' => 2, 'boxes' => array(
    array('label' => 'Copenhagen HQ', 'host' => 'cph-fw01', 'state' => 'offline', 'groups' => array(array('id' => 1, 'name' => 'Retail', 'color' => '')), 'version' => '1.1.5', 'seen' => 1,
        'policy' => 0, 'breakglass' => false, 'update' => null, 'op' => null, 'problem' => 'FLEET-E105: no answer from 100.64.0.3'),
    array('label' => 'Oslo', 'host' => 'osl-fw01', 'state' => 'online', 'groups' => array(), 'version' => '1.1.5', 'seen' => 1, 'policy' => 1, 'breakglass' => false,
        'update' => array('info', 'Update'), 'op' => array('text' => 'Updating cph', 'progress' => 40), 'problem' => '')));
$khid = fleet_kiosk_view($kdata, array(array('title' => 'Update Retail', 'done' => 1, 'total' => 3, 'percent' => 33)), true, 'NOC');
$kjson = json_encode($khid);
check(strpos($kjson, 'Copenhagen') === false && strpos($kjson, 'cph-fw01') === false && strpos($kjson, '100.64') === false && strpos($kjson, 'Retail') === false,
    'hidden names: no labels, hostnames, group names, addresses, error texts or operation titles');
check($khid['boxes'][0]['name'] === 'Firewall 1' && $khid['boxes'][0]['problem'] === '' && $khid['boxes'][1]['update'] === true && $khid['ops'][0]['title'] === 'Fleet operation',
    'hidden names: firewalls are numbered and error texts are left out');
check(fleet_kiosk_view($kdata, array(), false, 'NOC')['boxes'][0]['name'] === 'Copenhagen HQ', 'shown names: the labels are there');
list($kid, $kkey) = fleet_kiosk_create(array('name' => 'Wall', 'networks' => '10.20.5.0/24'), 'test');
check(strpos($kkey, 'fkk_') === 0 && strpos(json_encode(fleet_db()->query("SELECT * FROM kiosk_keys WHERE id = {$kid}")->fetch()), $kkey) === false, 'a kiosk key is kept only as a hash');
check(fleet_kiosk_check($kkey, '10.20.5.9', time())[0]['name'] === 'Wall' && fleet_kiosk_check($kkey, '10.30.0.1', time())[0] === null &&
    fleet_kiosk_check($kkey . 'x', '10.20.5.9', time())[0] === null && fleet_kiosk_check('nope', '10.20.5.9', time())[0] === null, 'a key works from its networks only, and only that key');
fleet_kiosk_revoke($kid, 'test');
check(fleet_kiosk_check($kkey, '10.20.5.9', time())[0] === null, 'a revoked key stops at once');

/* A new key for a screen: the old one stops at once, the settings stay, a revoked screen cannot be rotated. */
list($rid, $rkey) = fleet_kiosk_create(array('name' => 'Rotate me', 'networks' => '192.0.2.0/24'), 'test');
$rkey2 = fleet_kiosk_rotate($rid, 'test');
check($rkey2 !== $rkey && fleet_kiosk_check($rkey, '192.0.2.5', time())[0] === null && (fleet_kiosk_check($rkey2, '192.0.2.5', time())[0]['name'] ?? '') === 'Rotate me', 'a rotated screen key replaces the old one and keeps the settings');
fleet_kiosk_revoke($rid, 'test');
$rot_bad = false;
try { fleet_kiosk_rotate($rid, 'test'); } catch (InvalidArgumentException $e) { $rot_bad = true; }
check($rot_bad, 'a revoked screen cannot get a new key');

/* The firewall's own address is not a screen; a network that holds it is fine. */
check(fleet_kiosk_own_problem(array('10.20.5.1/32'), array('10.20.5.1')) !== null && fleet_kiosk_own_problem(array('fd00::1/128'), array('fd00::1')) !== null &&
    fleet_kiosk_own_problem(array('10.20.5.1/24', '10.20.5.9/32'), array('10.20.5.1')) === null, 'only the firewall itself as a screen is refused');
$own_bad = false;
try { fleet_kiosk_create(array('name' => 'Self', 'networks' => '10.20.5.1'), 'test'); } catch (InvalidArgumentException $e) { $own_bad = strpos($e->getMessage(), 'address of this firewall') !== false; }
check($own_bad, 'a new screen cannot be allowed from this firewall itself');

/* A device with the right link and the wrong address is remembered and can be allowed; one without the key is not. */
list($aid, $akey) = fleet_kiosk_create(array('name' => 'Allow me', 'networks' => '10.20.5.9'), 'test');
$arow = function () use ($aid) { return fleet_kiosk_row(fleet_db()->query("SELECT * FROM kiosk_keys WHERE id = {$aid}")->fetch()); };
fleet_kiosk_check($akey . 'x', '203.0.113.66', time());
check(fleet_kiosk_refused($arow(), time()) === null, 'a device without the key leaves no trace on the screen');
check(fleet_kiosk_check($akey, '10.20.6.4', time())[0] === null && fleet_kiosk_refused($arow(), time()) === '10.20.6.4', 'a device with the key and the wrong address is shown as refused');
check(fleet_kiosk_refused($arow(), time() + 8 * 86400) === null, 'a refusal is forgotten after a week');
$other = false;
try { fleet_kiosk_allow_refused($aid, '10.20.6.5', 'test'); } catch (InvalidArgumentException $e) { $other = true; }
check($other && fleet_kiosk_check($akey, '10.20.6.5', time())[0] === null, 'only the device that was shown can be allowed');
fleet_kiosk_check($akey, '10.20.6.4', time() + 120);
fleet_kiosk_allow_refused($aid, '10.20.6.4', 'test');
check(($arow()['networks'] === array('10.20.5.9/32', '10.20.6.4/32')) && (fleet_kiosk_check($akey, '10.20.6.4', time())[0]['name'] ?? '') === 'Allow me' && fleet_kiosk_refused($arow(), time()) === null,
    'an allowed device connects with the same link, and the notice goes away');
fleet_kiosk_revoke($aid, 'test');
