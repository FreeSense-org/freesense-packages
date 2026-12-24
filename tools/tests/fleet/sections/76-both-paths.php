<?php
/* Fleet controller tests: firewalls reached both directly and over Tailscale. Loaded by ../run.php (shares its variables). */

fleet_conn_set_fleet(array('conn_method' => 'both', 'conn_iface' => 'opt2'), 't');
check(fleet_conn_fleet_cfg() === array('method' => 'both', 'iface' => 'opt2'), '"Direct and Tailscale" for the fleet keeps the chosen interface');
fleet_conn_set_fleet(array('conn_method' => 'wireguard'), 't');
check(fleet_conn_fleet_cfg() === array('method' => 'wireguard', 'iface' => 'opt2'), 'and it is still there when Direct is chosen again');
fleet_setting_set('tailscale_api_token', fleet_seal('tskey-api-test0000000000', fleet_master_key()));
fleet_setting_set('tailscale_devices', json_encode(array('time' => time(), 'devices' => array(array('id' => '1', 'addresses' => array('100.64.0.7'), 'expires' => gmdate('c', time() + 86400))))));
$bp = fleet_ts_check(array('n-bp' => array('state' => array('method' => 'both', 'paths' => array(array('method' => 'direct', 'address' => '10.0.0.7'), array('method' => 'tailscale', 'address' => '100.64.0.7')))), 'n-wg' => array('state' => null)));
check((array_keys($bp) === array('n-bp')) && ($bp['n-bp']['problems'][0][0] === 'FLEET-E136'), 'a Tailscale key that expires is also reported beside a direct path');
fleet_db()->exec("DELETE FROM settings WHERE name IN ('conn_method', 'conn_iface', 'tailscale_api_token', 'tailscale_devices')");
