<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** Writes the generated configuration and certificate files, checks them with `radiusd -C`, and runs radiusd under supervision. */
final readonly class RadiusRuntime {
	public const string DAEMON = '/usr/local/sbin/radiusd';
	private const string STATE = '/var/run/freesense-freeradius';

	/** @param Closure(list<string>): CommandOutput|null $run */
	public function __construct(private ?PrivateServiceState $state = null, private ?Closure $run = null, private string $root = RadiusRenderer::ROOT) {}

	private function state(): PrivateServiceState {
		return $this->state ?? new PrivateServiceState(self::STATE);
	}

	private function run(array $argv): CommandOutput {
		return ($this->run ?? new GuardedCommand())($argv);
	}

	private function daemon(): SupervisedDaemon {
		return new SupervisedDaemon($this->state(), self::DAEMON, ['-f', '-d', $this->root, '-n', 'radiusd']);
	}

	public function running(): bool {
		if ($this->state === null && PrivateServiceState::absent(self::STATE)) {
			return false;
		}
		return $this->state()->exclusive(fn(): bool => $this->daemon()->pid() !== null);
	}

	/** The refid => description lists of the certificate manager that the forms offer. */
	public static function choices(DOMDocument $doc): array {
		$list = static function (string $tag, string $field) use ($doc): array {
			$rows = [];
			foreach ((new PkiSection($doc, $tag))->all() as $record) {
				if (PkiSection::pem($record, $field) !== '' && ($tag !== 'cert' || PkiSection::pem($record, 'prv') !== '')) {
					$rows[(string)$record['refid']] = (string)($record['descr'] ?? $record['refid']);
				}
			}
			return $rows;
		};
		return ['ca' => $list('ca', 'crt'), 'crl' => $list('crl', 'text'), 'cert' => $list('cert', 'crt')];
	}

	/** @return array<string,string> certificate file => PEM, for every certificate the saved pages select */
	public function certificates(DOMDocument $doc): array {
		$files = [];
		$read = static function (string $tag, string $refid, string $field) use ($doc): string {
			$record = $refid === '' || $refid === 'none' ? null : (new PkiSection($doc, $tag))->find($refid);
			$pem = $record === null ? '' : PkiSection::pem($record, $field);
			return $pem !== '' ? $pem : throw new RuntimeException('A certificate selected for FreeRADIUS is no longer in the certificate manager.');
		};
		$eap = RadiusSections::one($doc, 'eap');
		if ($eap['ssl_server_cert'] !== '') {
			$files[RadiusRenderer::CERTIFICATES['server']] = $read('cert', $eap['ssl_server_cert'], 'crt');
			$files[RadiusRenderer::CERTIFICATES['key']] = $read('cert', $eap['ssl_server_cert'], 'prv');
		}
		if ($eap['ssl_ca_cert'] !== '') {
			$files[RadiusRenderer::CERTIFICATES['ca']] = $read('ca', $eap['ssl_ca_cert'], 'crt')
				. ($eap['ssl_ca_crl'] !== '' && $eap['ssl_ca_crl'] !== 'none' ? $read('crl', $eap['ssl_ca_crl'], 'text') : '');
		}
		foreach ([1 => 'ldap', 2 => 'ldap2'] as $n => $page) {
			$ldap = RadiusSections::one($doc, $page);
			if ($ldap['ssl_ca_cert' . $n] !== '') {
				$files[RadiusRenderer::CERTIFICATES['ldap-ca' . $n]] = $read('ca', $ldap['ssl_ca_cert' . $n], 'crt');
			}
			if ($ldap['ssl_server_cert' . $n] !== '') {
				$files[RadiusRenderer::CERTIFICATES['ldap-cert' . $n]] = $read('cert', $ldap['ssl_server_cert' . $n], 'crt');
				$files[RadiusRenderer::CERTIFICATES['ldap-key' . $n]] = $read('cert', $ldap['ssl_server_cert' . $n], 'prv');
			}
		}
		return $files;
	}

	private function write(array $files): void {
		foreach (['', '/certs'] as $directory) {
			if (!is_dir($this->root . $directory) && !@mkdir($this->root . $directory, 0750, true) && !is_dir($this->root . $directory)) {
				throw new RuntimeException('Could not create the FreeRADIUS configuration directory.');
			}
		}
		foreach ($files as $name => $contents) {
			if (preg_match('~\A(?:certs/)?[a-z0-9._-]+\z~', $name) !== 1) {
				throw new RuntimeException('Invalid FreeRADIUS file name.');
			}
			PrivateFile::replace($this->root . '/' . $name, $contents);
		}
	}

	/** Render, install and check the configuration; start or reload the daemon. Returns the warnings of the rendering. */
	public function apply(DOMDocument $doc): array {
		$rendered = RadiusRenderer::render($doc);
		$certificates = $this->certificates($doc);
		return $this->state()->exclusive(function () use ($rendered, $certificates): array {
			$this->write($rendered['files'] + $certificates);
			if ($this->run([self::DAEMON, '-C', '-d', $this->root, '-n', 'radiusd'])->exitCode !== 0) {
				throw new RuntimeException('FreeRADIUS rejected the generated configuration. Check the settings.');
			}
			$daemon = $this->daemon();
			$daemon->stop(10);
			if ($rendered['listeners'] === 0) {
				return [...$rendered['warnings'], 'No authentication interface is configured, so the FreeRADIUS server is stopped.'];
			}
			$daemon->start(fn(int $pid): bool => true);
			return $rendered['warnings'];
		});
	}

	public function stop(): void {
		$this->state()->exclusive(fn() => $this->daemon()->stop(10));
	}
}
