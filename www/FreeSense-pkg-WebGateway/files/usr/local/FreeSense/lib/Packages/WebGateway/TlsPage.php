<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use FreeSense\Http\FileAttachment;
use FreeSense\Http\Packages\PackageFileReader;

/** Services > Web Gateway > TLS inspection: the mode, the signing authority, the lists, and the certificate clients must trust. */
final readonly class TlsPage extends FormPage implements PackageFileReader {
	public const string CERTIFICATE = 'inspection-ca.crt';

	protected function page(): string {
		return 'tls';
	}

	public function download(string $filename): ?FileAttachment {
		if ($filename !== self::CERTIFICATE) {
			return null;
		}
		[$settings, $context] = $this->gateway->load($this->gateway->store->document());
		$ca = $context->ca($settings['caref']);
		if ($ca === null) {
			return null;
		}
		$stream = fopen('php://temp', 'w+b');
		fwrite($stream, $ca['crt']);
		rewind($stream);
		return new FileAttachment($filename, strlen($ca['crt']), $stream);
	}
}
