<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** One passive-agent configuration and approval format for the two Zabbix 7 package origins. */
final readonly class AgentPolicy {
	private const array DEFAULTS = ['enabled'=>false,'servers'=>[],'bindings'=>[],'listenPort'=>10050,'timeout'=>3,'startAgents'=>3,
		'serverActive'=>[],'refreshActiveChecks'=>120,'bufferSend'=>5,'bufferSize'=>100,'tlsConnect'=>'unencrypted','tlsAccept'=>['unencrypted'],
		'tlsCa'=>'','tlsCaSystem'=>false,'tlsCrl'=>'','tlsCert'=>'','tlsPskIdentity'=>'','pskRef'=>'','userParameters'=>[]];
	/** Settings stored as an empty value when unset; the form schema omits them instead. */
	private const array OPTIONAL = ['serverActive','tlsCa','tlsCrl','tlsCert','tlsPskIdentity','userParameters','tlsAccept'];

	private function __construct(public array $settings, public array $listeners, public bool $rawTrusted = false) {}

	/** This policy with its raw content (userParameters) released for rendering or withheld; a policy is withheld unless a holder confirmed its content. */
	public function withTrust(bool $trusted): self { return new self($this->settings,$this->listeners,$trusted); }

	public function trusting(RawGate $gate): self { return $this->withTrust($gate->trusted(Raw::items($this->settings))); }

	/** The agent's own item name of a user parameter: a plain key or a flexible `key[*]`. */
	public static function userKey(string $key): bool {
		return preg_match('/\A[A-Za-z0-9_.-]{1,64}(?:\[\*\])?\z/',$key) === 1;
	}

	public function usesPsk(): bool { return self::pskMode($this->settings); }
	public function usesCertificate(): bool { return self::certMode($this->settings); }
	private static function pskMode(array $s): bool { return $s['tlsConnect'] === 'psk' || in_array('psk',$s['tlsAccept'],true); }
	private static function certMode(array $s): bool { return $s['tlsConnect'] === 'cert' || in_array('cert',$s['tlsAccept'],true); }

	private static function validate(#[\SensitiveParameter] array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['zabbix-agent']
			?? throw new \RuntimeException('The Zabbix Agent form registration is unavailable.');
		$reference = $input['pskRef'] ?? '';
		unset($input['pskRef'],$input['psk']);
		foreach (self::OPTIONAL as $name) {
			if (($input[$name] ?? null) === '' || ($input[$name] ?? null) === []) unset($input[$name]);
		}
		if (!is_string($reference) || ($reference !== '' && !preg_match('/\A[0-9a-f]{32}\z/',$reference))) throw new InvalidArgumentException('Invalid Zabbix PSK reference.');
		$settings = array_replace(self::DEFAULTS,$registration->draftFields('save',$input),['pskRef'=>$reference]);
		$servers = [];
		foreach ($settings['servers'] as $server) {
			$address = IpLiteral::parse($server)->selector();
			if (isset($servers[$address])) throw new InvalidField('servers','Enter each monitoring server address once.');
			$servers[$address] = true;
		}
		$settings['servers'] = array_keys($servers);
		$addresses = [];
		foreach ($settings['bindings'] as &$binding) {
			$address = IpLiteral::parse($binding['address'])->selector();
			if (isset($addresses[$address])) throw new InvalidField('bindings','Choose each listener address once.');
			$addresses[$address] = true;
			$binding['address'] = $address;
		}
		unset($binding);
		$active = [];
		foreach ($settings['serverActive'] as &$entry) {
			$entry['port'] ??= 10051;
			$host = IpLiteral::parse($entry['host'])?->selector() ?? strtolower(rtrim($entry['host'],'.'));
			$entry = ['host'=>$host,'port'=>$entry['port']];
			if (isset($active[$host.'/'.$entry['port']])) throw new InvalidField('serverActive','Enter each active server once.');
			$active[$host.'/'.$entry['port']] = true;
		}
		unset($entry);
		if ($settings['enabled'] && $settings['serverActive'] && ($settings['hostname'] ?? '') === '') {
			throw new InvalidField('hostname','Enter the hostname before using active checks.');
		}
		if (self::pskMode($settings) && $settings['tlsPskIdentity'] === '') throw new InvalidField('tlsPskIdentity','Enter the PSK identity for the PSK modes.');
		if (self::pskMode($settings) && $reference === '') throw new InvalidField('psk','Enter a pre-shared key for the PSK modes.');
		if (self::certMode($settings) && $settings['tlsCert'] === '') throw new InvalidField('tlsCert','Choose the agent certificate for the certificate modes.');
		if (self::certMode($settings) && $settings['tlsCa'] === '' && !$settings['tlsCaSystem']) {
			throw new InvalidField('tlsCa','Choose a certificate authority or use the system list for the certificate modes.');
		}
		foreach (['tlsCa','tlsCrl','tlsCert'] as $name) {
			if ($settings[$name] !== '' && !preg_match('/\A[0-9a-f]{13}\z/',$settings[$name])) throw new InvalidField($name,'Choose a listed certificate.');
		}
		$keys = [];
		foreach ($settings['userParameters'] as $row) {
			$key = $row['key'];
			if (!self::userKey($key)) throw new InvalidField('userParameters','A user parameter key is a name of letters, digits, dots, dashes and underscores, optionally followed by [*].');
			if (preg_match('/[\x00-\x1f\x7f]/',$row['command']) || trim($row['command']) === '') {
				throw new InvalidField('userParameters','A user parameter command is one line of text.');
			}
			if (isset($keys[strtolower(preg_replace('/\[\*\]\z/','',$key))])) throw new InvalidField('userParameters','Enter each user parameter key once.');
			$keys[strtolower(preg_replace('/\[\*\]\z/','',$key))] = true;
		}
		return $settings;
	}

	/** Freeze the selected role, address and native device together under the edit lock. */
	private static function listeners(array $settings, array $choices): array {
		$listeners = [];
		foreach ($settings['bindings'] as $binding) {
			$match = array_find($choices,static fn(array $choice): bool =>
				$choice['role'] === $binding['role'] && $choice['address'] === $binding['address']);
			if ($match === null) throw new InvalidField('bindings','Choose a current static address on the selected LAN or OPT interface.');
			$listeners[] = ['role'=>$match['role'],'device'=>$match['device'],'family'=>$match['family'],'address'=>$match['address'],'port'=>$settings['listenPort']];
		}
		return $listeners;
	}

	/**
	 * @param array<string,array<string,string>> $pki the current authorities (`ca`), certificates with a key (`cert`) and lists (`crl`) as refid => description
	 * @param string $reference the stored PSK for a PSK mode, or an empty string
	 */
	public function draft(#[\SensitiveParameter] array $input, array $choices, array $pki, string $reference): self {
		if (array_key_exists('pskRef',$input)) throw new InvalidArgumentException('Unexpected package settings.');
		unset($input['psk']);
		$settings = self::validate($input + ['pskRef'=>$reference]);
		foreach (['tlsCa'=>'ca','tlsCrl'=>'crl','tlsCert'=>'cert'] as $name=>$kind) {
			if ($settings[$name] !== '' && !isset($pki[$kind][$settings[$name]])) throw new InvalidField($name,'Choose a current entry of the certificate manager.');
		}
		if (!self::pskMode($settings) && $settings['pskRef'] !== '') {
			$settings['pskRef'] = '';
		}
		// Disabling a previously approved listener must still work after its assignment disappears.
		$choices = !$settings['enabled'] && $settings['bindings'] === $this->settings['bindings'] ? $this->listeners : $choices;
		return new self($settings,self::listeners($settings,$choices));
	}

	public function requireBindings(DOMDocument $doc): void {
		if ($this->settings['enabled'] && self::listeners($this->settings,InterfaceBinding::internalListenerAddresses($doc)) !== $this->listeners) {
			throw new InvalidField('bindings','A listener assignment changed. Review and save the current interface and address.');
		}
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record) !== 2 || !is_array($record['settings'] ?? null)
			|| !is_array($record['listeners'] ?? null) || !array_is_list($record['listeners'])) throw new InvalidArgumentException('Invalid Zabbix Agent policy.');
		$settings = self::validate($record['settings']);
		if (count($record['listeners']) !== count($settings['bindings'])) throw new InvalidArgumentException('Invalid Zabbix listener count.');
		$devices = $roles = $families = $listeners = [];
		foreach ($settings['bindings'] as $index=>$binding) {
			$listener = $record['listeners'][$index];
			if (!is_array($listener)) throw new InvalidArgumentException('Expected a recorded Zabbix listener.');
			$role = $binding['role'];
			$family = IpLiteral::parse($binding['address'])->version() === 4 ? 'ipv4' : 'ipv6';
			$device = $listener['device'] ?? null;
			if (count($listener) !== 5 || !is_string($device) || !InterfaceBinding::validDevice($device)
				|| ($listener['role'] ?? null) !== $role || ($listener['family'] ?? null) !== $family
				|| ($listener['address'] ?? null) !== $binding['address'] || ($listener['port'] ?? null) !== $settings['listenPort']
				|| ($roles[$role] ?? $device) !== $device || ($devices[$device] ?? $role) !== $role || isset($families[$role][$family])) {
				throw new InvalidArgumentException('Invalid approved Zabbix listener identity.');
			}
			$roles[$role] = $device;
			$devices[$device] = $role;
			$families[$role][$family] = true;
			$listeners[] = ['role'=>$role,'device'=>$device,'family'=>$family,'address'=>$binding['address'],'port'=>$settings['listenPort']];
		}
		return new self($settings,$listeners);
	}

	public function record(): array { return ['settings'=>$this->settings,'listeners'=>$this->listeners]; }

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','zabbixagentlts'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) return new self(self::DEFAULTS,[]);
		$record = JsonInput::decode(XmlFields::text($section),65536);
		if (!$record instanceof \stdClass || count(get_object_vars($record)) !== 2 || !($record->settings ?? null) instanceof \stdClass
			|| !is_array($record->settings->bindings ?? null) || !is_array($record->listeners ?? null)) {
			throw new InvalidArgumentException('Invalid saved Zabbix Agent configuration.');
		}
		$rows = static fn(mixed $row): array => $row instanceof \stdClass ? get_object_vars($row) : throw new InvalidArgumentException('Expected a Zabbix listener entry.');
		$settings = get_object_vars($record->settings);
		foreach (['bindings','serverActive','userParameters'] as $list) {
			if (isset($settings[$list])) {
				if (!is_array($settings[$list])) throw new InvalidArgumentException('Invalid saved Zabbix Agent configuration.');
				$settings[$list] = array_map($rows,$settings[$list]);
			}
		}
		return self::fromRecord(['settings'=>$settings,'listeners'=>array_map($rows,$record->listeners)]);
	}

	public function write(DOMDocument $doc): void {
		self::section($doc,true)->textContent = json_encode($this->record(),JSON_THROW_ON_ERROR);
	}

	public function snapshot(array $choices, array $pki = []): array {
		$visible = $this->settings;
		unset($visible['pskRef']);
		$visible['hasPsk'] = $this->settings['pskRef'] !== '';
		return $visible + ['listeners'=>$this->listeners,'availableBindings'=>$choices,'availableCertificates'=>$pki,
			'revision'=>hash('sha256',json_encode([$this->record(),$choices,$pki],JSON_THROW_ON_ERROR))];
	}
}
