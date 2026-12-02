<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
require $argv[1].'/src/usr/local/FreeSense/autoload.php';
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><interfaces><lan><enable/><if>'.htmlspecialchars($argv[2],ENT_XML1).'</if></lan></interfaces><virtualip><vip><mode>carp</mode><interface>lan</interface><subnet>192.0.2.250</subnet><subnet_bits>24</subnet_bits><vhid>7</vhid><advskew>0</advskew><advbase>1</advbase><password>fixture</password></vip></virtualip></freesense>');
$rows = (new FreeSense\Network\VirtualIp\CarpStatus())->observedBindings($doc);
echo $rows['7@192.0.2.250'] ?? 'unknown', "\n";
