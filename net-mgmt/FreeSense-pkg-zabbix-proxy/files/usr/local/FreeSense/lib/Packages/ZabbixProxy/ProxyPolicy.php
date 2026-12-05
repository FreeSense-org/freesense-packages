<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixProxy;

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

/** One proxy configuration and approval format for the two Zabbix 7 proxy package origins. */
final readonly class ProxyPolicy {
	public const string TRAPPER_DIRECTORY = '/var/db/zabbix-proxy';
	private const array DEFAULTS = ['enabled'=>false,'servers'=>[],'serverPort'=>10051,'hostname'=>'','bindings'=>[],'listenPort'=>10051,
		'proxyMode'=>'active','configFrequency'=>3600,'trapperTimeout'=>300,'startTrappers'=>5,
		'tlsConnect'=>'unencrypted','tlsAccept'=>['unencrypted'],'tlsCa'=>'','tlsCaSystem'=>false,'tlsCrl'=>'','tlsCert'=>'',
		'tlsPskIdentity'=>'','pskRef'=>'','startSnmpTrapper'=>false,'snmpTrapperFile'=>self::TRAPPER_DIRECTORY.'/zabbix_traps.tmp','advancedParams'=>''];
	/** Stored empty when unset; the form schema omits them instead. */
	private const array OPTIONAL = ['tlsCa','tlsCrl','tlsCert','tlsPskIdentity','tlsAccept','advancedParams','snmpTrapperFile'];
	/** Parameters the package owns: an operator line may never change the account, files, database or loaded code. */
	private const array RESERVED = ['allowroot','user','pidfile','logfile','logtype','dbname','dbhost','dbuser','dbpassword','dbsocket','dbport','dbschema',
		'include','loadmodule','loadmodulepath','externalscripts','sshkeylocation','tlscafile','tlscertfile','tlskeyfile','tlscrlfile','tlspskfile',
		'tlspskidentity','tlsconnect','tlsaccept','tlscipherall','tlscipherall13','tlscipher','tlscipher13','tlscipherpsk','tlscipherpsk13',
		'server','serverport','hostname','listenip','listenport','proxymode','configfrequency','trappertimeout','starttrappers','startsnmptrapper',
		'snmptrapperfile','sourceip','vaulttoken','vaulturl','vaultdbpath','vaulttlscertfile','vaulttlskeyfile','socketdir','enableremotecommands'];

	private function __construct(public array $settings, public array $listeners, public bool $rawTrusted = false) {}

	/** This policy with its raw content (advancedParams) released for rendering or withheld; a policy is withheld unless a holder confirmed its content. */
	public function withTrust(bool $trusted): self { return new self($this->settings,$this->listeners,$trusted); }

	public function trusting(RawGate $gate): self { return $this->withTrust($gate->trusted(Raw::items($this->settings))); }

	public function usesPsk(): bool { return self::pskMode($this->settings); }
	public function usesCertificate(): bool { return self::certMode($this->settings); }
	private static function pskMode(array $s): bool { return $s['tlsConnect'] === 'psk' || in_array('psk',$s['tlsAccept'],true); }
	private static function certMode(array $s): bool { return $s['tlsConnect'] === 'cert' || in_array('cert',$s['tlsAccept'],true); }

	/** The advanced parameters as typed: one `Key=value` per line, comments and blank lines allowed, no parameter the package owns. */
	public static function advancedLines(string $text): array {
		$lines = [];
		foreach (explode("\n",str_replace("\r\n","\n",$text)) as $line) {
			$line = trim($line);
			if ($line === '' || str_starts_with($line,'#')) continue;
			if (!preg_match('/\A([A-Za-z][A-Za-z0-9]{1,63})=([^\x00-\x1f\x7f]{0,1024})\z/',$line,$m)) {
				throw new InvalidField('advancedParams','Enter one Key=value parameter per line.');
			}
			if (in_array(strtolower($m[1]),self::RESERVED,true)) {
				throw new InvalidField('advancedParams','The parameter '.$m[1].' is managed by the settings above.');
			}
			$lines[] = $m[1].'='.$m[2];
		}
		if (count($lines) > 64) throw new InvalidField('advancedParams','Enter at most 64 parameters.');
		return $lines;
	}

	private static function validate(#[\SensitiveParameter] array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['zabbix-proxy']
			?? throw new \RuntimeException('The Zabbix Proxy form registration is unavailable.');
		$reference = $input['pskRef'] ?? '';
		unset($input['pskRef'],$input['psk']);
		foreach (self::OPTIONAL as $name) {
			if (($input[$name] ?? null) === '' || ($input[$name] ?? null) === []) unset($input[$name]);
		}
		if (!is_string($reference) || ($reference !== '' && !preg_match('/\A[0-9a-f]{32}\z/',$reference))) throw new InvalidArgumentException('Invalid Zabbix PSK reference.');
		$s = array_replace(self::DEFAULTS,$registration->draftFields('save',$input),['pskRef'=>$reference]);
		$servers = [];
		foreach ($s['servers'] as $server) {
			$host = IpLiteral::parse($server)?->selector() ?? strtolower(rtrim($server,'.'));
			if (isset($servers[$host])) throw new InvalidField('servers','Enter each server once.');
			$servers[$host] = true;
		}
		$s['servers'] = array_keys($servers);
		if ($s['enabled'] && $s['servers'] === []) throw new InvalidField('servers','Enter at least one Zabbix server.');
		if ($s['enabled'] && $s['hostname'] === '') throw new InvalidField('hostname','Enter the proxy name known to the server.');
		if ($s['hostname'] !== '' && !preg_match('/\A[A-Za-z0-9._-]{1,128}\z/',$s['hostname'])) {
			throw new InvalidField('hostname','A proxy name is letters, digits, dots, dashes and underscores.');
		}
		$addresses = [];
		foreach ($s['bindings'] as &$binding) {
			$address = IpLiteral::parse($binding['address'])->selector();
			if (isset($addresses[$address])) throw new InvalidField('bindings','Choose each listener address once.');
			$addresses[$address] = true;
			$binding['address'] = $address;
		}
		unset($binding);
		if ($s['enabled'] && $s['startTrappers'] > 0 && $s['bindings'] === []) {
			throw new InvalidField('bindings','Choose at least one listener address for the trapper.');
		}
		if (self::pskMode($s) && $s['tlsPskIdentity'] === '') throw new InvalidField('tlsPskIdentity','Enter the PSK identity for the PSK modes.');
		if (self::pskMode($s) && $reference === '') throw new InvalidField('psk','Enter a pre-shared key for the PSK modes.');
		if (self::certMode($s) && $s['tlsCert'] === '') throw new InvalidField('tlsCert','Choose the proxy certificate for the certificate modes.');
		if (self::certMode($s) && $s['tlsCa'] === '' && !$s['tlsCaSystem']) {
			throw new InvalidField('tlsCa','Choose a certificate authority or use the system list for the certificate modes.');
		}
		if ($s['tlsAccept'] === []) $s['tlsAccept'] = ['unencrypted'];
		foreach (['tlsCa','tlsCrl','tlsCert'] as $name) {
			if ($s[$name] !== '' && !preg_match('/\A[0-9a-f]{13}\z/',$s[$name])) throw new InvalidField($name,'Choose a listed certificate.');
		}
		if (!preg_match('~\A'.preg_quote(self::TRAPPER_DIRECTORY,'~').'/[A-Za-z0-9._-]{1,64}\z~',$s['snmpTrapperFile'])) {
			throw new InvalidField('snmpTrapperFile','Enter a file name inside '.self::TRAPPER_DIRECTORY.'.');
		}
		self::advancedLines($s['advancedParams']);
		return $s;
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
		if (!self::pskMode($settings)) $settings['pskRef'] = '';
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
			|| !is_array($record['listeners'] ?? null) || !array_is_list($record['listeners'])) throw new InvalidArgumentException('Invalid Zabbix Proxy policy.');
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
		foreach (['installedpackages','zabbixproxylts'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null || trim(XmlFields::text($section)) === '') return new self(self::DEFAULTS,[]);
		$record = JsonInput::decode(XmlFields::text($section),65536);
		if (!$record instanceof \stdClass || count(get_object_vars($record)) !== 2 || !($record->settings ?? null) instanceof \stdClass
			|| !is_array($record->settings->bindings ?? null) || !is_array($record->listeners ?? null)) {
			throw new InvalidArgumentException('Invalid saved Zabbix Proxy configuration.');
		}
		$rows = static fn(mixed $row): array => $row instanceof \stdClass ? get_object_vars($row) : throw new InvalidArgumentException('Expected a Zabbix listener entry.');
		$settings = get_object_vars($record->settings);
		$settings['bindings'] = array_map($rows,$settings['bindings']);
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
