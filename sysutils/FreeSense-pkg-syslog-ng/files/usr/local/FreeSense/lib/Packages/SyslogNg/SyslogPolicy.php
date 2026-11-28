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
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;
use stdClass;

/** Explicit IPv4 collection endpoints and package-owned default destination. */
final readonly class SyslogPolicy {
	private const array DEFAULTS = [
		'enabled'=>false, 'roles'=>[], 'protocol'=>'udp', 'port'=>5140,
		'logDirectory'=>'/var/syslog-ng', 'logFile'=>'default.log', 'archiveFrequency'=>'daily',
		'compress'=>true, 'compression'=>'gz', 'maxArchives'=>30, 'includeScl'=>false,
	];
	private const int MAX_BYTES = 16384;

	private function __construct(public array $settings, public array $listeners) {}

	private static function fields(array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['syslog-ng']
			?? throw new \RuntimeException('Syslog-ng settings registration is unavailable.');
		return $registration->draftFields('save',$input);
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
		$values['listeners'] = array_map(static fn(mixed $row): array => $row instanceof stdClass ? get_object_vars($row)
			: throw new InvalidArgumentException('Expected a saved Syslog-ng listener.'),$record->listeners);
		return self::fromRecord($values);
	}

	public function record(): array { return ['settings'=>$this->settings,'listeners'=>$this->listeners]; }

	public function snapshot(array $choices): array {
		return $this->settings + ['listeners'=>$this->listeners,'availableBindings'=>$choices,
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
		// Withdrawing a retired binding never requires recreating the missing network device.
		$available = $settings['enabled'] ? $choices : [...$choices,...$this->listeners];
		$next = self::bound($settings,self::bindings($settings['roles'],$available));
		self::section($doc,true)->textContent = json_encode($next->record(),JSON_THROW_ON_ERROR);
		return $next->snapshot($choices);
	}
}
