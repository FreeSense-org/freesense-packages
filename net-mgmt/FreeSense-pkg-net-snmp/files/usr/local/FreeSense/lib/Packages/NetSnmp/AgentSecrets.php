<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\IpLiteral;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Immutable referenced credentials stay outside XML, backups of XML, the public draft and process arguments. */
final readonly class AgentSecrets {
	private string $directory;

	public function __construct(ConfigurationStore $store) {
		$this->directory = $store->directory.'/net-snmp-secrets';
	}

	/** RFC 3414 Appendix A.2. Hash exactly 1 MiB of cyclic passphrase octets without retaining the passphrase. */
	private static function masterKey(#[\SensitiveParameter] string $password): string {
		$size = strlen($password);
		if ($size < 8 || $size > 255 || !TextFormat::PrintableLine->accepts($password)) throw new RuntimeException('Invalid USM passphrase.');
		$block = str_repeat($password, intdiv(8192, $size) + 1);
		$hash = hash_init('sha1');
		$remaining = 1048576;
		while ($remaining >= strlen($block)) {
			hash_update($hash,$block);
			$remaining -= strlen($block);
		}
		hash_update($hash,substr($block,0,$remaining));
		return hash_final($hash);
	}

	public function storeUser(string $id, #[\SensitiveParameter] string $authSecret, #[\SensitiveParameter] string $privSecret): void {
		$this->create($id,'usm',self::masterKey($authSecret)."\n".self::masterKey($privSecret));
	}

	public function user(string $id): array {
		$keys = explode("\n",$this->read($id,'usm'));
		if (count($keys) !== 2 || !preg_match('/\A[0-9a-f]{40}\z/',$keys[0]) || !preg_match('/\A[0-9a-f]{40}\z/',$keys[1])) {
			throw new RuntimeException('Invalid polling user credential.');
		}
		return ['authKey'=>$keys[0],'privKey'=>$keys[1]];
	}

	public function storeCommunity(string $id, #[\SensitiveParameter] string $community): void {
		if (!TextFormat::SnmpCommunity->accepts($community)) throw new RuntimeException('Invalid community credential.');
		$this->create($id,'community',$community);
	}

	public function community(string $id): string {
		$value = $this->read($id,'community');
		if (!TextFormat::SnmpCommunity->accepts($value)) throw new RuntimeException('Invalid community credential.');
		return $value;
	}

	/** VACM community mapping is first-match. One credential cannot grant competing views on an overlapping source. */
	public static function claimSource(array &$seen, #[\SensitiveParameter] string $community, IpLiteral $source): void {
		$key = hash('sha256',$community);
		foreach ($seen[$key] ?? [] as $existing) {
			if ($source->overlaps($existing)) throw new InvalidField('source','This community already covers part of the source range.');
		}
		$seen[$key][] = $source;
	}

	private function path(string $id, string $kind): string {
		if (!TextFormat::Identifier128->accepts($id)) throw new RuntimeException('Invalid SNMP credential reference.');
		return $this->directory.'/'.$id.'.'.$kind;
	}

	private function read(string $id, string $kind): string {
		PrivateServiceState::requireDirectory($this->directory);
		return PrivateFile::read($this->path($id,$kind),128) ?? throw new RuntimeException('A required SNMP credential is unavailable.');
	}

	/** Called under the configuration write lock, before publishing an XML reference. */
	private function create(string $id, string $kind, #[\SensitiveParameter] string $contents): void {
		$path = $this->path($id,$kind);
		new PrivateServiceState($this->directory);
		if (@lstat($path) !== false) throw new RuntimeException('The new SNMP credential reference is in use.');
		PrivateFile::replace($path,$contents);
	}
}
