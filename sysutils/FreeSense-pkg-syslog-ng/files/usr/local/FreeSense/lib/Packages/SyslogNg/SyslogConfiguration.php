<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

final class SyslogConfiguration {
	/** Private files of the TLS receiver, written by the runtime from the certificate manager: certificate, key and authority. */
	public const string TLS = '/var/run/freesense-syslog-ng/tls';
	public const array TLS_PARTS = ['crt','key','ca'];

	public static function file(SyslogPolicy $policy): string {
		return $policy->settings['logDirectory'].'/'.$policy->settings['logFile'];
	}

	/** The custom objects that are rendered: none while they wait for the confirmation of a holder of the advanced grant. */
	private static function emitted(SyslogPolicy $policy): array {
		return $policy->objectsConfirmed ? $policy->settings['objects'] : [];
	}

	/** @return list<string> what the configuration leaves out */
	public static function issues(SyslogPolicy $policy): array {
		return $policy->settings['objects'] !== [] && !$policy->objectsConfirmed
			? ['The custom objects are not used until a holder of the advanced privilege confirms them.'] : [];
	}

	/** The operator's objects in the pinned order: by object type, then name. */
	private static function objects(SyslogPolicy $policy): array {
		$objects = self::emitted($policy);
		usort($objects,static fn(array $a, array $b): int => [$a['type'],$a['name']] <=> [$b['type'],$b['name']]);
		$lines = [];
		foreach ($objects as $object) {
			$body = rtrim($object['parameters']);
			if (!str_ends_with($body,';')) $body .= ';';
			$lines[] = in_array($object['type'],['log','options'],true) ? $object['type'].' '.$body : $object['type'].' '.$object['name'].' '.$body;
		}
		return $lines;
	}

	public static function render(SyslogPolicy $policy): string {
		$s = $policy->settings;
		$lines = ['@version: 4.2'];
		if ($s['includeScl']) $lines[] = '@include "scl.conf"';
		if (!array_filter(self::emitted($policy),static fn(array $object): bool => $object['type'] === 'options')) {
			$lines[] = 'options { flush-lines(1); keep-hostname(yes); use-dns(no); };';
		}
		$lines[] = 'source _DEFAULT { internal();';
		$tls = $s['protocol'] === 'tls' ? sprintf(' tls(key-file("%1$s.key") cert-file("%1$s.crt") ca-file("%1$s.ca"))',self::TLS) : '';
		foreach ($policy->listeners as $row) {
			$lines[] = sprintf('  syslog(ip("%s") port(%d) transport("%s")%s);',$row['address'],$s['port'],$s['protocol'],$tls);
		}
		$lines[] = '};';
		$lines[] = 'destination _DEFAULT { file("'.self::file($policy).'" create-dirs(no) owner(root) group(wheel) perm(0600)); };';
		$lines[] = 'log { source(_DEFAULT); destination(_DEFAULT); };';
		return implode("\n",[...$lines,...self::objects($policy)])."\n";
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
