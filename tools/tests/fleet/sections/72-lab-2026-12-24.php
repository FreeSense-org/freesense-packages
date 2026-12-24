<?php
/* Fleet controller tests: found while updating a lab fleet on 24 December 2026. Loaded by ../run.php (shares its variables). */

$l24 = $repo . '/sysutils/FreeSense-pkg-Fleet/files/usr/local';
$l24run = (string)file_get_contents($l24 . '/sbin/freesense-fleet-run');
$l24users = substr($l24run, (int)strpos($l24run, "if (\$cmd === 'users') {"));
$l24users = substr($l24users, 0, (int)strpos($l24users, "\texit(0);\n}\n"));
check(strpos($l24users, 'fleet_bundles_push(') !== false, 'a user sync also sends the user lock to firewalls that are new to a user group');

/* The first check after a release can time out while the firewall loads the catalogue: it is asked once more, and only then. */
$l24up = (string)file_get_contents($l24 . '/pkg/fleet/fleet_updates.inc');
check(strpos($l24up, "foreach (\$refresh ? array('?refresh=true', '') : array('') as \$query) {") !== false, 'an update check that got no answer is asked a second time');
