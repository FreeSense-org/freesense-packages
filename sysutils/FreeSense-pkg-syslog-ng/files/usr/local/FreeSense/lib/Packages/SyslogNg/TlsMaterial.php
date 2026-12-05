<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use DOMDocument;
use FreeSense\System\Certificates\PkiSection;
use RuntimeException;

/** The server certificate, its key and the client authority of the TLS receiver, read from the certificate manager at approval and boot. */
final readonly class TlsMaterial {
	/** @return array<string,string> part => PEM; empty unless the approved receiver uses TLS */
	public function files(?SyslogPolicy $policy, DOMDocument $doc): array {
		if (!$policy?->settings['enabled'] || $policy->settings['protocol'] !== 'tls') return [];
		$read = static function(string $tag, string $refid, string $field) use ($doc): string {
			$record = (new PkiSection($doc,$tag))->find($refid);
			$pem = $record === null ? '' : PkiSection::pem($record,$field);
			return $pem !== '' ? $pem : throw new RuntimeException('A certificate selected for the receiver is no longer in the certificate manager.');
		};
		$s = $policy->settings;
		return ['crt'=>$read('cert',$s['certificate'],'crt'),'key'=>$read('cert',$s['certificate'],'prv'),'ca'=>$read('ca',$s['dca'],'crt')];
	}
}
