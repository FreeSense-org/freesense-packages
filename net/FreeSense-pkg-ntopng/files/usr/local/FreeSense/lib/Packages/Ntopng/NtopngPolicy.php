<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Ntopng;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The ntopng settings, the interface bindings they resolve to and the approval format. */
final readonly class NtopngPolicy {
	public const int PORT = 3000;
	private const array DEFAULTS = ['enabled'=>false,'keepData'=>true,'passwordRef'=>'','serverInterface'=>'all','serverIpv4'=>true,'serverIpv6'=>false,
		'roles'=>['lan'],'promiscuous'=>false,'dnsMode'=>0,'networks'=>[],'customConfig'=>'','maxmindAccount'=>'','maxmindKeyRef'=>''];
	private const array OPTIONAL = ['networks','customConfig','maxmindAccount'];
	/** Options the package owns: an operator line may not move the data, the web roots, the account or the listeners. */
	private const array RESERVED = ['daemon','pid','data-dir','user','http-port','https-port','interface','dns-mode','local-networks','no-promisc',
		'redis','docs-dir','httpdocs-dir','scripts-dir','callbacks-dir','install-dir','pcap-dir','capture-direction','disable-login','disable-autologin','community',
		'zmq-encryption-key','zmq-encrypt-pwd','sticky-hosts','cpu-affinity','core-affinity','shutdown-when-done','dump-timeline'];

	private function __construct(public array $settings, public array $listeners, public array $devices) {}

	public function usesTls(): bool { return true; }

	/** The ntopng command line options, one `--key[=value]` per line; short options and package-owned names are refused. */
	public static function customLines(string $text): array {
		$lines = [];
		foreach (explode("\n",str_replace("\r\n","\n",$text)) as $line) {
			$line = trim($line);
			if ($line === '' || str_starts_with($line,'#')) continue;
			if (!preg_match('/\A--([a-z][a-z0-9-]{1,40})(?:=([^\x00-\x1f\x7f]{0,512}))?\z/',$line,$m)) {
				throw new InvalidField('customConfig','Enter one --key=value option per line.');
			}
			if (in_array($m[1],self::RESERVED,true)) throw new InvalidField('customConfig','The option --'.$m[1].' is managed by the settings above.');
			$lines[] = $line;
		}
		if (count($lines) > 64) throw new InvalidField('customConfig','Enter at most 64 options.');
		return $lines;
	}

	private static function validate(#[\SensitiveParameter] array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['ntopng'] ?? throw new \RuntimeException('The ntopng form registration is unavailable.');
		$passwordRef = $input['passwordRef'] ?? '';
		$keyRef = $input['maxmindKeyRef'] ?? '';
		unset($input['passwordRef'],$input['maxmindKeyRef'],$input['password'],$input['passwordConfirm'],$input['maxmindKey']);
		foreach (self::OPTIONAL as $name) {
			if (($input[$name] ?? null) === '' || ($input[$name] ?? null) === []) unset($input[$name]);
		}
		if (isset($input['networks']) && is_array($input['networks'])) {
			// A stored network without a name carries an empty one; the form leaves it out.
			$input['networks'] = array_map(static fn(mixed $row): mixed => is_array($row) && ($row['name'] ?? null) === '' ? array_diff_key($row,['name'=>1]) : $row,$input['networks']);
		}
		foreach ([$passwordRef,$keyRef] as $reference) {
			if (!is_string($reference) || ($reference !== '' && !preg_match('/\A[0-9a-f]{32}\z/',$reference))) throw new InvalidArgumentException('Invalid ntopng secret reference.');
		}
		$s = array_replace(self::DEFAULTS,$registration->draftFields('save',$input),['passwordRef'=>$passwordRef,'maxmindKeyRef'=>$keyRef]);
		if ($s['serverInterface'] !== 'all' && !InterfaceBinding::validInternalRole($s['serverInterface'])) {
			throw new InvalidField('serverInterface','Choose All or an internal LAN or OPT interface.');
		}
		if (!$s['serverIpv4'] && !$s['serverIpv6']) throw new InvalidField('serverIpv4','At least one of Server IPv4 or Server IPv6 must be enabled.');
		$cidrs = $names = [];
		foreach ($s['networks'] as &$row) {
			$ip = IpLiteral::parse($row['cidr']);
			if ($ip?->prefix === null) throw new InvalidField('networks','Enter each local network as an address with a prefix.');
			$row['cidr'] = inet_ntop(inet_pton(explode('/',$row['cidr'],2)[0])).'/'.$ip->prefix;
			$row['name'] = $row['name'] ?? '';
			if ($row['name'] !== '' && !preg_match('/\A[A-Za-z0-9_]{1,32}\z/',$row['name'])) {
				throw new InvalidField('networks','A network name is letters, digits and underscores.');
			}
			if (isset($cidrs[$row['cidr']])) throw new InvalidField('networks','Enter each local network once.');
			$cidrs[$row['cidr']] = true;
		}
		unset($row);
		if ($s['enabled'] && $s['passwordRef'] === '') throw new InvalidField('password','Enter the ntopng admin password.');
		if ($s['enabled'] && $s['roles'] === []) throw new InvalidField('roles','Select at least one interface to monitor.');
		if ($s['maxmindAccount'] !== '' && !preg_match('/\A[0-9]{1,16}\z/',$s['maxmindAccount'])) throw new InvalidField('maxmindAccount','Enter the numeric MaxMind account ID.');
		if (($s['maxmindAccount'] === '') !== ($s['maxmindKeyRef'] === '')) throw new InvalidField('maxmindKey','Enter the MaxMind account ID together with its license key.');
		self::customLines($s['customConfig']);
		return $s;
	}

	/** The web server listener and the monitored devices, frozen under the edit lock. */
	private static function bindings(array $settings, DOMDocument $doc, bool $enforce): array {
		$listeners = [];
		if ($settings['serverInterface'] !== 'all') {
			$family = $settings['serverIpv4'] ? 'ipv4' : 'ipv6';
			$match = array_find(InterfaceBinding::internalListenerAddresses($doc),static fn(array $choice): bool =>
				$choice['role'] === $settings['serverInterface'] && $choice['family'] === $family);
			if ($match === null) {
				if ($enforce) throw new InvalidField('serverInterface','Choose an interface with a static address of the selected family.');
			} else {
				$listeners[] = ['role'=>$match['role'],'device'=>$match['device'],'family'=>$family,'address'=>$match['address'],'port'=>self::PORT];
			}
		}
		$available = InterfaceBinding::diagnosticAssignments($doc);
		$devices = [];
		foreach ($settings['roles'] as $role) {
			if (!isset($available[$role])) {
				if ($enforce) throw new InvalidField('roles','Select currently enabled, assigned interfaces.');
				continue;
			}
			$devices[$role] = $available[$role];
		}
		return [$listeners,$devices];
	}

	/** @param string $passwordRef the stored admin password hash, @param string $keyRef the stored MaxMind key; both may be unchanged references */
	public static function draft(#[\SensitiveParameter] array $input, DOMDocument $doc, string $passwordRef, string $keyRef): self {
		unset($input['password'],$input['passwordConfirm'],$input['maxmindKey']);
		$settings = self::validate($input + ['passwordRef'=>$passwordRef,'maxmindKeyRef'=>$keyRef]);
		[$listeners,$devices] = self::bindings($settings,$doc,$settings['enabled']);
		return new self($settings,$listeners,$devices);
	}

	public function requireBindings(DOMDocument $doc): void {
		if ($this->settings['enabled'] && self::bindings($this->settings,$doc,true) !== [$this->listeners,$this->devices]) {
			throw new InvalidField('roles','An interface assignment changed. Review and save the current interfaces.');
		}
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record) !== 3 || !is_array($record['settings'] ?? null) || !is_array($record['listeners'] ?? null)
			|| !array_is_list($record['listeners']) || !is_array($record['devices'] ?? null)) throw new InvalidArgumentException('Invalid ntopng policy.');
		$settings = self::validate($record['settings']);
		$listeners = [];
		foreach ($record['listeners'] as $listener) {
			if (!is_array($listener) || array_keys($listener) !== ['role','device','family','address','port'] || !is_string($listener['device'])
				|| !InterfaceBinding::validDevice($listener['device']) || $listener['role'] !== $settings['serverInterface']
				|| !in_array($listener['family'],['ipv4','ipv6'],true) || $listener['port'] !== self::PORT
				|| IpLiteral::parse((string)$listener['address'])?->selector() !== $listener['address']) throw new InvalidArgumentException('Invalid approved ntopng listener.');
			$listeners[] = $listener;
		}
		if (count($listeners) > 1 || ($settings['serverInterface'] === 'all') !== ($listeners === [])) throw new InvalidArgumentException('Invalid approved ntopng listener count.');
		if (array_keys($record['devices']) !== array_values(array_filter($settings['roles'],static fn(string $role): bool => isset($record['devices'][$role])))
			|| array_any($record['devices'],static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))
			|| ($settings['enabled'] && count($record['devices']) !== count($settings['roles']))) throw new InvalidArgumentException('Invalid approved ntopng interfaces.');
		return new self($settings,$listeners,$record['devices']);
	}

	public function record(): array { return ['settings'=>$this->settings,'listeners'=>$this->listeners,'devices'=>$this->devices]; }

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','ntopng'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null || trim(XmlFields::text($section)) === '') return new self(self::DEFAULTS,[],[]);
		$record = JsonInput::decode(XmlFields::text($section),65536);
		if (!$record instanceof \stdClass) throw new InvalidArgumentException('Invalid saved ntopng configuration.');
		$value = static function(mixed $node) use (&$value): mixed {
			return $node instanceof \stdClass ? array_map($value,get_object_vars($node)) : (is_array($node) ? array_map($value,$node) : $node);
		};
		return self::fromRecord($value($record));
	}

	public function write(DOMDocument $doc): void {
		self::section($doc,true)->textContent = json_encode($this->record(),JSON_THROW_ON_ERROR);
	}

	public function snapshot(DOMDocument $doc): array {
		$visible = $this->settings;
		unset($visible['passwordRef'],$visible['maxmindKeyRef']);
		$choices = ['roles'=>InterfaceBinding::diagnosticAssignments($doc),'servers'=>array_values(array_unique(array_column(InterfaceBinding::internalListenerAddresses($doc),'role')))];
		return $visible + ['hasPassword'=>$this->settings['passwordRef'] !== '','hasMaxmindKey'=>$this->settings['maxmindKeyRef'] !== '',
			'listeners'=>$this->listeners,'devices'=>$this->devices,'availableRoles'=>$choices['roles'],'availableServerInterfaces'=>$choices['servers'],
			'protocol'=>'https','port'=>self::PORT,
			'revision'=>hash('sha256',json_encode([$this->record(),$choices],JSON_THROW_ON_ERROR))];
	}
}
