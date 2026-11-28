<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The runtime asks the system for the private telemetry group; the lookup must reach System\CommandOutput.
use FreeSense\Packages\Telegraf\TelegrafRuntime;

require dirname(__DIR__,2) . '/freesense/src/usr/local/FreeSense/autoload.php';
require dirname(__DIR__) . '/net-mgmt/FreeSense-pkg-Telegraf/files/usr/local/FreeSense/lib/Packages/Telegraf/TelegrafRuntime.php';

try {
	$group = (new ReflectionMethod(TelegrafRuntime::class,'group'))->invoke(null);
	if (!is_int($group) || $group < 1) throw new LogicException('The telemetry group is not a positive group number.');
} catch (RuntimeException $e) {
	// Hosts without the account (the portable image) or without /usr/bin/id refuse with an operator message.
	if (!in_array($e->getMessage(),['The private telemetry account is unavailable.','Cannot start system query.'],true)) throw $e;
}
echo "Telegraf group lookup reaches the System command reader.\n";
