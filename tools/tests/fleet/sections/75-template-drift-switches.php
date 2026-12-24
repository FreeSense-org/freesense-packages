<?php
/* Fleet controller tests: a pushed rule that was switched off or turned round on the firewall. Loaded by ../run.php (shares its variables). */

$td = fleet_tlist_item_from('rules', array('key' => 'blk', 'action' => 'block', 'iface' => 'lan', 'proto' => 'tcp', 'src' => 'any', 'dst' => '10.0.0.0/8', 'port' => '22', 'descr' => 'x'));
$td_raw = array('id' => 3, 'type' => 'block', 'interface' => 'lan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => array('any' => ''), 'destination' => array('address' => '10.0.0.0/8', 'port' => '22'), 'descr' => '[Fleet:T1:blk] x');
$td_act = function (array $change) use ($td, $td_raw): array { return fleet_tlist_plan('rules', 1, array($td), array(array_merge($td_raw, $change)))[0]; };
check($td_act(array())['action'] === 'same', 'an untouched rule is in sync');
$td_missed = array();
foreach (array('disabled' => array('disabled' => ''), 'inverted destination' => array('destination' => array('address' => '10.0.0.0/8', 'port' => '22', 'not' => '')), 'source port' => array('source' => array('any' => '', 'port' => '99')),
    'schedule' => array('sched' => 'never'), 'IP version' => array('ipprotocol' => 'inet6')) as $what => $change) {
	$p = $td_act($change);
	if (($p['action'] !== 'update') || (strpos($p['detail'], $what) === false)) {
		$td_missed[] = $what;
	}
}
check(empty($td_missed), 'a rule that was switched off or turned round is a difference: ' . implode(', ', $td_missed));
$td_body = fleet_tlist_body('rules', 1, $td);
check(($td_body['disabled'] === false) && ($td_body['dstnot'] === false) && ($td_body['sched'] === '') && (fleet_tlist_item_from_raw('rules', 'blk', array('disabled' => '') + $td_raw) === null),
    'applying the template switches it on again; a switched-off rule is not adopted as an active one');
$td_nat = fleet_tlist_item_from('nat', array('key' => 'web', 'iface' => 'wan', 'proto' => 'tcp', 'port' => '443', 'target' => '10.0.0.10'));
$td_nraw = array('id' => 0, 'interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => array('any' => ''), 'destination' => array('network' => 'wanip', 'port' => '443'), 'target' => '10.0.0.10',
    'local-port' => '443', 'descr' => '[Fleet:T9:web]', 'disabled' => false);
check((fleet_tlist_plan('nat', 9, array($td_nat), array($td_nraw))[0]['action'] === 'same') && (fleet_tlist_plan('nat', 9, array($td_nat), array(array('disabled' => true) + $td_nraw))[0]['action'] === 'update') &&
    (fleet_tlist_plan('nat', 9, array($td_nat), array(array('source' => array('address' => '1.2.3.4')) + $td_nraw))[0]['action'] === 'update'), 'the same for a port forward, whether its switch is missing or false');
