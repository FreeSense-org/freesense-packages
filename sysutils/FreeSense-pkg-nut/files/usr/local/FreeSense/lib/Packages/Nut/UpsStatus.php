<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Nut;

use FreeSense\System\CommandOutput;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Keep administrative native driver parameters and authentication data outside every status projection. */
final class UpsStatus {
	private const array FLAGS=['OL'=>'Online','OB'=>'On battery','LB'=>'Low battery','HB'=>'High battery','RB'=>'Replace battery',
		'CHRG'=>'Charging','DISCHRG'=>'Discharging','BYPASS'=>'Bypass','CAL'=>'Calibrating','OVER'=>'Overloaded','TRIM'=>'Trimming',
		'BOOST'=>'Boosting','FSD'=>'Forced shutdown','OFF'=>'Offline','ALARM'=>'Alarm'];
	private const array FIELDS=['ups.status','ups.alarm','ups.mfr','ups.model','ups.serial','ups.firmware','ups.load','ups.test.result',
		'device.mfr','device.model','device.serial','battery.charge','battery.runtime','battery.voltage','battery.type','battery.date',
		'input.voltage','input.frequency','output.voltage','output.frequency','ups.temperature'];

	public static function read(string $source): array {
		$result=CommandOutput::read(['/usr/bin/timeout','3','/usr/local/bin/upsc','-W','1',$source],65536);
		if ($result->exitCode!==0) { throw new RuntimeException('UPS data server is unavailable.'); }
		return self::parse($result->stdout);
	}

	public static function parse(string $data): array {
		if (strlen($data)>65536) { throw new RuntimeException('UPS status exceeds the output limit.'); }
		$variables=[];
		foreach (explode("\n",$data) as $line) {
			$pair=explode(': ',$line,2);
			if (count($pair)!==2 || !in_array($pair[0],self::FIELDS,true)) { continue; }
			if (isset($variables[$pair[0]]) || strlen($pair[1])>256 || !TextFormat::PrintableLine->accepts($pair[1])) {
				throw new RuntimeException('Invalid UPS status.');
			}
			$variables[$pair[0]]=$pair[1];
		}
		$flags=preg_split('/\s+/',trim($variables['ups.status']??''),flags:PREG_SPLIT_NO_EMPTY);
		if (!$flags) { throw new RuntimeException('UPS status is unavailable.'); }
		if (in_array('WAIT',$flags,true)) { return ['state'=>'pending','summary'=>'UPS driver is initializing','variables'=>$variables]; }
		$labels=[];
		foreach ($flags as $flag) { if (isset(self::FLAGS[$flag])) { $labels[]=self::FLAGS[$flag]; } }
		$alert=isset($variables['ups.alarm']) || (bool)array_intersect($flags,['OB','LB','RB','BYPASS','OVER','FSD','OFF','ALARM']);
		return ['state'=>$alert?'alert':'online','summary'=>$labels?implode(', ',$labels):'Unknown UPS status','variables'=>$variables];
	}
}
