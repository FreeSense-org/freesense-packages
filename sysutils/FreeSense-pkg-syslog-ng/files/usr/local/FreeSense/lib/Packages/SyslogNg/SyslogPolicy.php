<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;
use stdClass;

/** Explicit IPv4 collection endpoints and package-owned default destination. */
final readonly class SyslogPolicy {
	private const array DEFAULTS = [
		'enabled'=>false, 'roles'=>[], 'protocol'=>'udp', 'port'=>5140,
		'logDirectory'=>'/var/syslog-ng', 'logFile'=>'default.log', 'archiveFrequency'=>'daily',
		'compress'=>true, 'compression'=>'gz', 'maxArchives'=>30, 'includeScl'=>false, 'dca'=>'', 'certificate'=>'', 'objects'=>[],
	];
	/** Settings stored empty when unset; the form schema omits them. */
	private const array OPTIONAL = ['dca','certificate','objects'];
	private const int MAX_BYTES = 131072;

	private function __construct(public array $settings, public array $listeners, public bool $objectsConfirmed = false) {}

	/** The same policy with the custom objects marked as confirmed (or not) by a holder of the advanced grant; a stored record is never confirmed. */
	public function withObjectsConfirmed(bool $confirmed): self { return new self($this->settings,$this->listeners,$confirmed); }

	private static function fields(array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['syslog-ng']
			?? throw new \RuntimeException('Syslog-ng settings registration is unavailable.');
		foreach (self::OPTIONAL as $name) {
			if (($input[$name] ?? null) === '' || ($input[$name] ?? null) === []) unset($input[$name]);
		}
		foreach ($input['objects'] ?? [] as $index=>$object) {
			if (is_array($object) && ($object['description'] ?? null) === '') unset($input['objects'][$index]['description']);
		}
		$settings = array_replace(self::DEFAULTS,$registration->draftFields('save',$input));
		$seen = [];
		foreach ($settings['objects'] as $index=>$object) {
			$object += ['description'=>''];
			if (!preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,63}\z/',$object['name'])) {
				throw new InvalidField('objects','An object name starts with a letter or underscore and holds letters, digits and underscores.');
			}
			if ($object['name'] === '_DEFAULT' && in_array($object['type'],['source','destination','log'],true)) {
				throw new InvalidField('objects','The name _DEFAULT belongs to the default receiver objects.');
			}
			if (isset($seen[$object['type'].'/'.$object['name']])) throw new InvalidField('objects','Enter each object type and name once.');
			$seen[$object['type'].'/'.$object['name']] = true;
			if (preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/',$object['parameters']) || trim($object['parameters']) === '') {
				throw new InvalidField('objects','Object parameters are text without control characters.');
			}
			if (preg_match('/^\s*@/m',$object['parameters'])) throw new InvalidField('objects','Object parameters cannot contain @ directives.');
			$settings['objects'][$index] = ['type'=>$object['type'],'name'=>$object['name'],'description'=>$object['description'],
				'parameters'=>str_replace("\r\n","\n",$object['parameters'])];
		}
		foreach (['dca','certificate'] as $name) {
			if ($settings[$name] !== '' && !preg_match('/\A[0-9a-f]{13}\z/',$settings[$name])) throw new InvalidField($name,'Choose a listed receiver certificate.');
		}
		return $settings;
	}

	public static function choices(DOMDocument $doc): array {
		return array_values(array_filter(InterfaceBinding::configuredListenerAddresses($doc,false),
			static fn(array $row): bool => $row['family'] === 'ipv4'));
	}

	private static function bindings(array $roles, array $choices): array {
		$available = array_column($choices,null,'role');
		$rows = [];
		foreach ($roles as $role) {
			$row = $available[$role] ?? throw new InvalidField('roles','Select an enabled interface with a unique static IPv4 address.');
			$rows[] = ['role'=>$role,'device'=>$row['device'],'family'=>'ipv4','address'=>$row['address']];
		}
		return $rows;
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record) !== 2 || !is_array($record['settings'] ?? null)
			|| !is_array($record['listeners'] ?? null) || !array_is_list($record['listeners'])) {
			throw new InvalidArgumentException('Invalid Syslog-ng settings record.');
		}
		return self::bound(self::fields($record['settings']),$record['listeners']);
	}

	private static function bound(array $settings, array $rows): self {
		if (count($rows) !== count($settings['roles'])) throw new InvalidField('roles','Each role must have an exact listener binding.');
		$devices = $addresses = $listeners = [];
		foreach ($rows as $index=>$row) {
			if (!is_array($row) || count($row) !== 4 || ($row['role'] ?? null) !== $settings['roles'][$index]
				|| ($row['family'] ?? null) !== 'ipv4' || !is_string($row['device'] ?? null) || !InterfaceBinding::validDevice($row['device'])
				|| !is_string($row['address'] ?? null) || !TextFormat::Ipv4Unicast->accepts($row['address'])
				|| isset($devices[$row['device']]) || isset($addresses[$row['address']])) {
				throw new InvalidField('roles','Invalid or ambiguous Syslog-ng listener binding.');
			}
			$devices[$row['device']] = $addresses[$row['address']] = true;
			$listeners[] = ['role'=>$row['role'],'device'=>$row['device'],'family'=>'ipv4','address'=>$row['address']];
		}
		return new self($settings,$listeners);
	}

	private static function section(DOMDocument $doc, bool $create): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','syslogng'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc,false);
		if ($section === null) return new self(self::DEFAULTS,[]);
		$record = JsonInput::decode(XmlFields::text($section),self::MAX_BYTES);
		if (!$record instanceof stdClass || !($record->settings ?? null) instanceof stdClass || !is_array($record->listeners ?? null)) {
			throw new InvalidArgumentException('Invalid saved Syslog-ng configuration.');
		}
		$values = get_object_vars($record);
		$values['settings'] = get_object_vars($record->settings);
		if (isset($values['settings']['objects'])) {
			if (!is_array($values['settings']['objects'])) throw new InvalidArgumentException('Invalid saved Syslog-ng objects.');
			$values['settings']['objects'] = array_map(static fn(mixed $row): array => $row instanceof stdClass ? get_object_vars($row)
				: throw new InvalidArgumentException('Expected a saved Syslog-ng object.'),$values['settings']['objects']);
		}
		$values['listeners'] = array_map(static fn(mixed $row): array => $row instanceof stdClass ? get_object_vars($row)
			: throw new InvalidArgumentException('Expected a saved Syslog-ng listener.'),$record->listeners);
		return self::fromRecord($values);
	}

	public function record(): array { return ['settings'=>$this->settings,'listeners'=>$this->listeners]; }

	/** @return array{ca:array<string,string>,cert:array<string,string>} refid => description of the authorities and certificates with a key */
	public static function pki(DOMDocument $doc): array {
		$list = static function(string $tag, bool $key) use ($doc): array {
			$rows = [];
			foreach ((new PkiSection($doc,$tag))->all() as $record) {
				if (PkiSection::pem($record,'crt') !== '' && (!$key || PkiSection::pem($record,'prv') !== '')) {
					$rows[(string)$record['refid']] = (string)($record['descr'] ?? $record['refid']);
				}
			}
			return $rows;
		};
		return ['ca'=>$list('ca',false),'cert'=>$list('cert',true)];
	}

	public function snapshot(array $choices, array $pki = []): array {
		return $this->settings + ['listeners'=>$this->listeners,'availableBindings'=>$choices,'availableCertificates'=>$pki,
			'revision'=>hash('sha256',json_encode([$this->record(),$choices],JSON_THROW_ON_ERROR))];
	}

	public function requireBindings(DOMDocument $doc): void {
		if ($this->settings['enabled'] && self::bindings($this->settings['roles'],self::choices($doc)) !== $this->listeners) {
			throw new InvalidField('roles','A Syslog-ng listener moved. Review and save the selected interfaces.');
		}
	}

	public function replace(DOMDocument $doc, string $revision, array $input): array {
		$choices = self::choices($doc);
		if (!hash_equals($this->snapshot($choices)['revision'],$revision)) throw new \DomainException('Syslog-ng settings or interfaces changed. Reload before saving.');
		$settings = self::fields($input);
		$pki = self::pki($doc);
		foreach (['dca'=>'ca','certificate'=>'cert'] as $name=>$kind) {
			if ($settings[$name] !== '' && !isset($pki[$kind][$settings[$name]])) throw new InvalidField($name,'Choose a current certificate manager entry for the receiver.');
		}
		// Withdrawing a retired binding never requires recreating the missing network device.
		$available = $settings['enabled'] ? $choices : [...$choices,...$this->listeners];
		$next = self::bound($settings,self::bindings($settings['roles'],$available));
		self::section($doc,true)->textContent = json_encode($next->record(),JSON_THROW_ON_ERROR);
		return $next->snapshot($choices,$pki);
	}
}
