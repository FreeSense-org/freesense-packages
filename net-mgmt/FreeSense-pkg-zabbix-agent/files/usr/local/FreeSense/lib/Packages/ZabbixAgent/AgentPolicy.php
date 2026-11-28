<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\ZabbixAgent;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** One passive-agent configuration and approval format for the two Zabbix 7 package origins. */
final readonly class AgentPolicy {
	private const array DEFAULTS = ['enabled'=>false,'servers'=>[],'bindings'=>[],'listenPort'=>10050,'timeout'=>3,'startAgents'=>3];

	private function __construct(public array $settings, public array $listeners) {}

	private static function validate(array $input): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['zabbix-agent']
			?? throw new \RuntimeException('The Zabbix Agent form registration is unavailable.');
		$settings = $registration->draftFields('save',$input);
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

	public function draft(array $input, array $choices): self {
		$settings = self::validate($input);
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
		$record = JsonInput::decode(XmlFields::text($section),16384);
		if (!$record instanceof \stdClass || count(get_object_vars($record)) !== 2 || !($record->settings ?? null) instanceof \stdClass
			|| !is_array($record->settings->bindings ?? null) || !is_array($record->listeners ?? null)) {
			throw new InvalidArgumentException('Invalid saved Zabbix Agent configuration.');
		}
		$rows = static fn(mixed $row): array => $row instanceof \stdClass ? get_object_vars($row) : throw new InvalidArgumentException('Expected a Zabbix listener entry.');
		$settings = get_object_vars($record->settings);
		$settings['bindings'] = array_map($rows,$settings['bindings']);
		return self::fromRecord(['settings'=>$settings,'listeners'=>array_map($rows,$record->listeners)]);
	}

	public function write(DOMDocument $doc): void {
		self::section($doc,true)->textContent = json_encode($this->record(),JSON_THROW_ON_ERROR);
	}

	public function snapshot(array $choices): array {
		return $this->settings + ['listeners'=>$this->listeners,'availableBindings'=>$choices,
			'revision'=>hash('sha256',json_encode([$this->record(),$choices],JSON_THROW_ON_ERROR))];
	}
}
