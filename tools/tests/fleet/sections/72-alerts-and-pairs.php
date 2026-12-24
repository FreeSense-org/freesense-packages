<?php
/* Fleet controller tests: alerts that repeat, and which firewalls are an HA pair. Loaded by ../run.php (shares its variables). */

$al = fleet_db();
$al->exec('DELETE FROM alerts');
$al_events = function () use ($al): string { return implode(',', $al->query('SELECT event FROM alerts ORDER BY id')->fetchAll(PDO::FETCH_COLUMN)); };
fleet_alert('offline', 'n-al-1', 'gone');
fleet_alert('offline', 'n-al-1', 'gone again');
fleet_alert('online', 'n-al-1', 'back');
fleet_alert('offline', 'n-al-1', 'gone once more');
fleet_alert('offline', 'n-al-2', 'another one');
check($al_events() === 'offline,online,offline,offline', 'a firewall that goes offline again soon after it came back is told again: ' . $al_events());
$al->exec('DELETE FROM alerts');
fleet_alert('ha_problem', 'n-al-1', 'B does not answer');
fleet_alert('ha_problem', 'n-al-1', 'B does not answer');
fleet_alert('ha_problem', 'n-al-1', 'both are MASTER');
check($al_events() === 'ha_problem,ha_problem', 'split-brain after "member down" is told, the same problem twice is not');
$al->exec('DELETE FROM alerts');

/* A problem of a pair is told on the second look. */
check((fleet_ha_alert_step('', '', 'down b') === array('', null)) && (fleet_ha_alert_step('', 'down b', 'down b') === array('down b', 'ha_problem')) &&
    (fleet_ha_alert_step('down b', 'down b', 'down b') === array('down b', null)) && (fleet_ha_alert_step('', 'down b', '') === array('', null)) &&
    (fleet_ha_alert_step('down b', 'down b', '') === array('', 'ha_ok')) && (fleet_ha_alert_step('down b', 'down b', 'split x') === array('down b', null)) &&
    (fleet_ha_alert_step('down b', 'split x', 'split x') === array('split x', 'ha_problem')), 'one missed check of a pair raises no alarm, two do; the end is told once');

/* Which firewalls belong together. */
$hap = function (string $id, array $vips, string $peer = '', array $own = array()): array {
	$st = array('carp_vips' => array(), 'hasync' => array('peer' => $peer), 'webgui' => array_map(function ($a) { return array('name' => 'x', 'url' => "https://{$a}"); }, $own));
	foreach ($vips as $k => $state) {
		list($vhid, $addr) = explode('@', $k);
		$st['carp_vips'][] = array('vhid' => (int)$vhid, 'address' => $addr, 'state' => $state);
	}
	return array('node_id' => $id, 'state' => 'online', 'misses' => 0, 'status' => $st);
};
$hap_of = function (array $boxes): array { return array_column(fleet_ha_pairs($boxes), 'nodes'); };
$lan = '1@192.168.1.1/24';
check($hap_of(array($hap('custA-1', array($lan => 'MASTER', '2@198.51.100.1/29' => 'MASTER')), $hap('custB-1', array($lan => 'MASTER', '2@203.0.113.1/29' => 'MASTER')))) === array(),
    'two customers that reuse a LAN address are no pair (each has its own WAN address)');
check($hap_of(array($hap('custA-1', array($lan => 'MASTER'), '10.1.0.2'), $hap('custB-1', array($lan => 'MASTER'), '10.2.0.2'))) === array(), 'two primaries are no pair');
check($hap_of(array($hap('A1', array($lan => 'MASTER'), '10.1.0.2', array('10.1.0.1')), $hap('A2', array($lan => 'BACKUP'), '', array('10.1.0.2')),
    $hap('B1', array($lan => 'MASTER'), '10.2.0.2', array('10.2.0.1')), $hap('B2', array($lan => 'BACKUP'), '', array('10.2.0.2')))) === array(array('A1', 'A2'), array('B1', 'B2')),
    'two real pairs with the same address are two pairs, told apart by where each pushes its configuration');
check($hap_of(array($hap('A1', array($lan => 'MASTER', '2@198.51.100.1/29' => 'MASTER')), $hap('A2', array($lan => 'BACKUP', '2@198.51.100.1/29' => 'BACKUP')),
    $hap('B1', array($lan => 'MASTER', '2@203.0.113.1/29' => 'MASTER')), $hap('B2', array($lan => 'BACKUP', '2@203.0.113.1/29' => 'BACKUP')))) === array(array('A1', 'A2'), array('B1', 'B2')),
    'or by their other addresses');
check($hap_of(array($hap('A1', array($lan => 'MASTER', '2@198.51.100.1/29' => 'MASTER')), $hap('A2', array($lan => 'BACKUP')))) === array(array('A1', 'A2')), 'a pair where one address is missing on one side is still a pair');
