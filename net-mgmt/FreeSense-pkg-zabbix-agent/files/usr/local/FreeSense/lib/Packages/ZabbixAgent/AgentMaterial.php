<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/**
 * The private files of the agent's TLS modes. The certificate manager supplies authority, list, certificate and key; the pre-shared key
 * lives in an immutable referenced file outside the XML, the public draft and process arguments.
 */
final readonly class AgentMaterial {
	private string $directory;

	public function __construct(ConfigurationStore $store) {
		$this->directory = $store->directory.'/zabbix-agent-secrets';
	}

	public static function validPsk(#[\SensitiveParameter] string $psk): bool {
		return preg_match('/\A[0-9a-fA-F]{32,512}\z/',$psk) === 1;
	}

	private function path(string $reference): string {
		if (!preg_match('/\A[0-9a-f]{32}\z/',$reference)) throw new RuntimeException('Invalid Zabbix PSK reference.');
		return $this->directory.'/'.$reference.'.psk';
	}

	/** Called under the configuration write lock, before the reference is published. */
	public function installPsk(string $reference, #[\SensitiveParameter] string $psk): void {
		if (!self::validPsk($psk)) throw new RuntimeException('Invalid pre-shared key.');
		$path = $this->path($reference);
		new PrivateServiceState($this->directory);
		if (@lstat($path) !== false) throw new RuntimeException('The new PSK reference is in use.');
		PrivateFile::replace($path,strtolower($psk));
	}

	private function psk(string $reference): string {
		PrivateServiceState::requireDirectory($this->directory);
		$value = PrivateFile::read($this->path($reference),520) ?? throw new RuntimeException('The approved pre-shared key is unavailable.');
		return self::validPsk($value) ? $value."\n" : throw new RuntimeException('The stored pre-shared key is invalid.');
	}

	/** The refid => description lists the form offers. Only certificates with a key can be the agent certificate. */
	public static function choices(DOMDocument $doc): array {
		$list = static function(string $tag, callable $keep) use ($doc): array {
			$rows = [];
			foreach ((new PkiSection($doc,$tag))->all() as $record) {
				if ($keep($record)) $rows[(string)$record['refid']] = (string)($record['descr'] ?? $record['refid']);
			}
			return $rows;
		};
		return ['ca'=>$list('ca',static fn(array $r): bool => PkiSection::pem($r,'crt') !== ''),
			'crl'=>$list('crl',static fn(array $r): bool => PkiSection::pem($r,'text') !== ''),
			'cert'=>$list('cert',static fn(array $r): bool => PkiSection::pem($r,'crt') !== '' && PkiSection::pem($r,'prv') !== '')];
	}

	/** @return array<string,string> file name => contents for the selected references */
	public function files(AgentPolicy $policy, DOMDocument $doc): array {
		$s = $policy->settings;
		$read = static function(string $tag, string $refid, string $field) use ($doc): string {
			$record = (new PkiSection($doc,$tag))->find($refid);
			$pem = $record === null ? '' : PkiSection::pem($record,$field);
			return $pem !== '' ? $pem : throw new RuntimeException('A certificate selected for the agent is no longer in the certificate manager.');
		};
		$files = [];
		foreach (AgentConfiguration::materialNames($policy) as $name) {
			$files[$name] = match ($name) {
				'ca'=>$read('ca',$s['tlsCa'],'crt'), 'crl'=>$read('crl',$s['tlsCrl'],'text'),
				'cert'=>$read('cert',$s['tlsCert'],'crt'), 'key'=>$read('cert',$s['tlsCert'],'prv'), 'psk'=>$this->psk($s['pskRef']),
			};
		}
		return $files;
	}

	/** @param array<string,string> $files */
	public static function digest(array $files): string {
		ksort($files);
		return $files === [] ? '' : hash('sha256',json_encode($files,JSON_THROW_ON_ERROR));
	}
}
