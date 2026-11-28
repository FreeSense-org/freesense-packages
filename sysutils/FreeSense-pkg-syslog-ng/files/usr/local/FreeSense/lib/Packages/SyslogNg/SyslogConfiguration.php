<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

final class SyslogConfiguration {
	public static function file(SyslogPolicy $policy): string {
		return $policy->settings['logDirectory'].'/'.$policy->settings['logFile'];
	}

	public static function render(SyslogPolicy $policy): string {
		$s = $policy->settings;
		$lines = ['@version: 4.2'];
		if ($s['includeScl']) $lines[] = '@include "scl.conf"';
		$lines[] = 'options { flush-lines(1); keep-hostname(yes); use-dns(no); };';
		$lines[] = 'source s_default { internal();';
		foreach ($policy->listeners as $row) {
			$lines[] = sprintf('  syslog(ip("%s") port(%d) transport("%s"));',$row['address'],$s['port'],$s['protocol']);
		}
		$lines[] = '};';
		$lines[] = 'destination d_default { file("'.self::file($policy).'" create-dirs(no) owner(root) group(wheel) perm(0600)); };';
		$lines[] = 'log { source(s_default); destination(d_default); };';
		return implode("\n",$lines)."\n";
	}

	public static function rotation(SyslogPolicy $policy, string $shadow, string $next): string {
		$s = $policy->settings;
		$lines = [$shadow.' {', '  '.$s['archiveFrequency'], '  rotate '.$s['maxArchives'], '  notifempty', '  nocreate', '  allowhardlink'];
		if (!$s['compress']) $lines[] = '  nocompress';
		else {
			$bzip = $s['compression'] === 'bz2';
			array_push($lines,'  compress','  compresscmd /usr/bin/'.($bzip ? 'bzip2' : 'gzip'),
				'  uncompresscmd /usr/bin/'.($bzip ? 'bunzip2' : 'gunzip'),'  compressext .'.$s['compression']);
		}
		// Across the handover, the previous inode stays accessible through its private archive link.
		array_push($lines,'  prerotate','    /bin/mv -f '.escapeshellarg($next).' '.escapeshellarg(self::file($policy)).' || exit 1',
			'    /usr/local/sbin/syslog-ng-ctl --control='.SyslogRuntime::CONTROL.' reopen || exit 1','  endscript','}');
		return implode("\n",$lines)."\n";
	}
}
