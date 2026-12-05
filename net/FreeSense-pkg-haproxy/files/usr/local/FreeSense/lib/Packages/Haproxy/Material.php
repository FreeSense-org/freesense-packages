<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use FreeSense\System\Certificates\PkiSection;

/**
 * The certificate material haproxy.cfg refers to: certificates with their private keys, authorities and revocation lists of the certificate
 * manager, as PEM text. The renderer asks for files by reference id and never reads the configuration itself.
 */
final readonly class Material {
	/**
	 * @param array<string,array{crt:string,prv:string,caref:string,descr:string}> $certs refid => record
	 * @param array<string,array{crt:string,prv:string,caref:string,descr:string}> $cas
	 * @param array<string,string> $crls refid => PEM text
	 */
	public function __construct(private array $certs = [], private array $cas = [], private array $crls = []) {}

	public static function fromDocument(DOMDocument $doc): self {
		$records = static function (string $tag) use ($doc): array {
			$found = [];
			foreach ((new PkiSection($doc, $tag))->all() as $record) {
				$refid = (string)($record['refid'] ?? '');
				if ($refid === '') {
					continue;
				}
				$found[$refid] = ['crt' => PkiSection::pem($record, 'crt'), 'prv' => PkiSection::pem($record, 'prv'), 'caref' => (string)($record['caref'] ?? ''),
					'descr' => (string)($record['descr'] ?? $refid)];
			}
			return $found;
		};
		$crls = [];
		foreach ((new PkiSection($doc, 'crl'))->all() as $record) {
			$crls[(string)($record['refid'] ?? '')] = PkiSection::pem($record, 'text');
		}
		return new self($records('cert'), $records('ca'), $crls);
	}

	/** The record of a certificate or, as haproxy_lookup_cert did, of an authority. @return ?array{crt:string,prv:string,caref:string,descr:string} */
	private function record(string $refid): ?array {
		return $this->cas[$refid] ?? $this->certs[$refid] ?? null;
	}

	/** Certificate text, followed by its private key when asked (as a client certificate or a bundle needs it). */
	public function certificate(string $refid, bool $withKey = false): string {
		$record = $this->record($refid);
		if ($record === null) {
			return '';
		}
		return $record['crt'] . ($withKey && $record['prv'] !== '' ? "\r\n" . $record['prv'] : '');
	}

	public function revocationList(string $refid): string {
		return $this->crls[$refid] ?? '';
	}

	/** @return list<string> the PEM texts of the authorities above a certificate, nearest first */
	private function chain(?array $record): array {
		$pems = [];
		$seen = [];
		while ($record !== null && $record['caref'] !== '' && !isset($seen[$record['caref']])) {
			$seen[$record['caref']] = true;
			$record = $this->cas[$record['caref']] ?? null;
			if ($record !== null && $record['crt'] !== '') {
				$pems[] = $record['crt'];
			}
		}
		return $pems;
	}

	private static function selfSigned(string $pem): bool {
		$parsed = @openssl_x509_parse($pem);
		return is_array($parsed) && ($parsed['subject'] ?? 1) === ($parsed['issuer'] ?? 2);
	}

	/** Certificate, private key and every issuing authority except the self-signed root, the file haproxy serves for a frontend. */
	public function fullChain(string $refid): string {
		$record = $this->record($refid);
		if ($record === null) {
			return '';
		}
		$text = $record['crt'] . ($record['prv'] !== '' ? "\r\n" . $record['prv'] : '');
		foreach ($this->chain($record) as $pem) {
			if (self::selfSigned($pem)) {
				break;
			}
			$text .= "\r\n" . $pem;
		}
		return $text;
	}

	/** The issuing authorities of a certificate (root included), which `openssl ocsp` verifies a response against. */
	public function issuers(string $refid): string {
		$pems = $this->chain($this->record($refid));
		return $pems === [] ? '' : "\r\n" . implode("\r\n", $pems);
	}

	/** @return list<string> the common name, or every subject alternative name, of a certificate */
	public function names(string $refid, bool $alternative): array {
		$record = $this->certs[$refid] ?? null;
		$parsed = $record === null || $record['crt'] === '' ? false : @openssl_x509_parse($record['crt']);
		if (!is_array($parsed)) {
			return [];
		}
		if (!$alternative) {
			$common = $parsed['subject']['CN'] ?? '';
			return is_string($common) && $common !== '' ? [$common] : [];
		}
		$names = [];
		foreach (explode(',', (string)($parsed['extensions']['subjectAltName'] ?? '')) as $entry) {
			$entry = trim($entry);
			if (str_starts_with($entry, 'DNS:')) {
				$names[] = substr($entry, 4);
			}
		}
		return $names;
	}

	/** The description of a certificate, which names its ACLs. */
	public function description(string $refid): string {
		return ($this->certs[$refid] ?? [])['descr'] ?? $refid;
	}

	/** The OCSP responder of a certificate, or null when it names none. */
	public static function ocspUrl(string $pem): ?string {
		$parsed = @openssl_x509_parse($pem);
		if (is_array($parsed) && preg_match('/OCSP - URI:(\S+)/', (string)($parsed['extensions']['authorityInfoAccess'] ?? ''), $match) === 1
			&& preg_match('~\Ahttps?://[A-Za-z0-9._:\[\]-]+(?:/[^\s\x00-\x1f]*)?\z~', $match[1]) === 1) {
			return $match[1];
		}
		return null;
	}
}
