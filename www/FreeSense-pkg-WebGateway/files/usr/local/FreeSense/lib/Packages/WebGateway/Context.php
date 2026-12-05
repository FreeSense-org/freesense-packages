<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\AccountExpiry;
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Certificates\PkiSection;
use InvalidArgumentException;

/**
 * What the settings refer to in the rest of the System: the internal interfaces a client may use, the certificate authorities that
 * have a key, the LDAP and RADIUS servers and the local users. Built from the configuration only, so rendering and validation stay
 * testable. Key material never leaves this object except through `ca()` for the files of an inspecting gateway.
 */
final readonly class Context {
	/**
	 * @param array<string,array{label:string,addresses:list<string>,networks:list<string>}> $roles internal interface role => facts
	 * @param array<string,array{descr:string,crt:string,prv:string}> $authorities certificate authorities with a private key, by reference
	 * @param array<string,AuthServer> $servers LDAP and RADIUS servers by name
	 * @param array<string,string> $users enabled local users with a password hash, by name
	 */
	public function __construct(public array $roles = [], private array $authorities = [], public array $servers = [], public array $users = [],
		public bool $companion = false) {}

	public static function fromDocument(DOMDocument $doc, bool $companion = false, ?int $now = null): self {
		$roles = [];
		$byRole = [];
		foreach (InterfaceBinding::configuredListenerAddresses($doc, true) as $row) {
			$byRole[$row['role']][] = $row['address'];
		}
		foreach (InterfaceBinding::selectableInternalBindings($doc) as $role => $binding) {
			$networks = [];
			foreach ([['ipaddr', 'subnet'], ['ipaddrv6', 'subnetv6']] as [$address, $bits]) {
				$value = trim((string)$binding->field($address));
				$length = trim((string)$binding->field($bits));
				if ($value !== '' && ctype_digit($length) && ($network = Rules::network($value, (int)$length)) !== null) {
					$networks[] = $network;
				}
			}
			$roles[$role] = ['label' => $binding->field('descr') ?: strtoupper($role), 'addresses' => $byRole[$role] ?? [], 'networks' => $networks];
		}
		$authorities = [];
		foreach ((new PkiSection($doc, 'ca'))->all() as $record) {
			$crt = PkiSection::pem($record, 'crt');
			$prv = PkiSection::pem($record, 'prv');
			if ($crt !== '' && $prv !== '') {
				$authorities[(string)$record['refid']] = ['descr' => (string)($record['descr'] ?? $record['refid']), 'crt' => $crt, 'prv' => $prv];
			}
		}
		$servers = [];
		foreach ((new DOMXPath($doc))->query('/freesense/system/authserver') ?: [] as $element) {
			$values = [];
			foreach (XmlFields::elements($element) as $child) {
				$values[$child->tagName] = XmlFields::text($child, allowCdata: true);
			}
			try {
				$server = new AuthServer($values);
			} catch (InvalidArgumentException) {
				continue;
			}
			$servers[$server->name()] = $server;
		}
		$users = [];
		$expiry = new AccountExpiry();
		foreach ((new DOMXPath($doc))->query('/freesense/system/user') ?: [] as $element) {
			$name = trim((string)XmlFields::optionalText($element, 'name'));
			$hash = trim((string)(XmlFields::optionalText($element, 'bcrypt-hash') ?? XmlFields::optionalText($element, 'sha512-hash')));
			if ($name !== '' && $hash !== '' && XmlFields::child($element, 'disabled') === null
				&& !$expiry->expired(trim((string)XmlFields::optionalText($element, 'expires')), $now ?? time())) {
				$users[$name] = $hash;
			}
		}
		return new self($roles, $authorities, $servers, $users, $companion);
	}

	/** @return array<string,string> reference => description of the authorities a gateway may sign with */
	public function authorities(): array {
		return array_map(static fn(array $ca): string => $ca['descr'], $this->authorities);
	}

	/** @return array{descr:string,crt:string,prv:string}|null */
	public function ca(string $refid): ?array {
		return $this->authorities[$refid] ?? null;
	}

	/** @return array<string,string> server name => `ldap` or `radius` */
	public function serverTypes(): array {
		return array_map(static fn(AuthServer $server): string => $server->type(), $this->servers);
	}

	/** Every address and network of the selected client interfaces, as listener lines need them. @return list<string> */
	public function networks(array $roles): array {
		$networks = [];
		foreach ($roles as $role) {
			array_push($networks, ...($this->roles[$role]['networks'] ?? []));
		}
		return array_values(array_unique($networks));
	}

	/** Facts of the whole context a page must re-read before it saves: a digest, no secrets. */
	public function digest(): string {
		return hash('sha256', json_encode([$this->roles, array_keys($this->authorities), $this->serverTypes(), $this->companion], JSON_THROW_ON_ERROR));
	}
}
