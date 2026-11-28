<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NetSnmp;

use DOMDocument;
use DOMElement;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** The approval record carries immutable private references. Its public projection never carries these references. */
final readonly class AgentPolicy {
	public const int MAX_ROWS = 64;
	private const array DEFAULT_GENERAL = ['enabled'=>false,'bindings'=>[],'maxGetbulkRepeats'=>0,'maxGetbulkResponses'=>0];
	private const array DEFAULT_HOST = ['location'=>'','contact'=>'','name'=>'','description'=>''];

	private function __construct(public array $general, public array $host, public array $devices,
		public array $users, public array $communities) {}

	public static function validate(string $operation, #[\SensitiveParameter] array $fields): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['net-snmp'] ?? throw new \RuntimeException('NET-SNMP form registration unavailable.');
		return $registration->draftFields($operation,$fields);
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages','netsnmp'] as $name) {
			$child = XmlFields::child($parent,$name);
			if ($child === null && !$create) return null;
			$parent = $child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) return new self(self::DEFAULT_GENERAL,self::DEFAULT_HOST,[],[],[]);
		$bytes = XmlFields::text($section);
		$saved = JsonInput::decode($bytes,131072);
		if (!$saved instanceof \stdClass || count(get_object_vars($saved)) !== 5
			|| !($saved->general ?? null) instanceof \stdClass || !($saved->host ?? null) instanceof \stdClass
			|| (!($saved->devices ?? null) instanceof \stdClass && ($saved->devices ?? null) !== [])
			|| !is_array($saved->users ?? null) || !is_array($saved->communities ?? null)) {
			throw new InvalidArgumentException('Invalid NET-SNMP configuration.');
		}
		$members = static fn(mixed $row): array => $row instanceof \stdClass ? get_object_vars($row) : throw new InvalidArgumentException('Invalid polling record.');
		return self::fromRecord(['general'=>get_object_vars($saved->general),'host'=>get_object_vars($saved->host),'devices'=>(array)$saved->devices,
			'users'=>array_map($members,$saved->users),'communities'=>array_map($members,$saved->communities)]);
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record) !== 5) throw new InvalidArgumentException('Invalid NET-SNMP approval record.');
		foreach (['general','host','devices','users','communities'] as $field) {
			if (!is_array($record[$field] ?? null)) throw new InvalidArgumentException('Invalid NET-SNMP approval section.');
		}
		$general = self::validate('saveGeneral',$record['general']);
		$general['bindings'] = AgentBindings::normalize($general['bindings']);
		$host = self::validate('saveHost',$record['host']);
		$devices = $record['devices'];
		$roles = array_values(array_unique(array_column($general['bindings'],'role')));
		if (array_keys($devices) !== $roles || count($devices) !== count(array_unique($devices,SORT_REGULAR))
			|| array_any($devices,static fn(mixed $d): bool => !is_string($d) || !InterfaceBinding::validDevice($d))) {
			throw new InvalidArgumentException('Invalid NET-SNMP address ownership.');
		}
		$users = self::catalog($record['users'],true);
		$communities = self::catalog($record['communities'],false);
		return new self($general,$host,$devices,$users,$communities);
	}

	private static function catalog(array $rows, bool $users): array {
		$field = $users ? 'users' : 'communities';
		if (!array_is_list($rows) || count($rows) > self::MAX_ROWS) throw new InvalidField($field,'The polling catalog exceeds the row limit.');
		$results = $ids = $refs = $names = [];
		foreach ($rows as $row) {
			$ref = is_array($row) ? ($row['credential'] ?? null) : null;
			if (!is_string($ref) || !TextFormat::Identifier128->accepts($ref) || isset($refs[$ref])
				|| !isset($row['id']) || isset($row['authSecret']) || isset($row['privSecret']) || isset($row['community'])) {
				throw new InvalidArgumentException('Invalid saved polling credential reference.');
			}
			unset($row['credential']);
			$row = self::validate($users ? 'saveUser' : 'saveCommunity',$row);
			if (isset($ids[$row['id']])) throw new InvalidArgumentException('Duplicate polling record ID.');
			$ids[$row['id']] = $refs[$ref] = true;
			$row['baseOid'] = '.'.ltrim($row['baseOid'],'.');
			if ($users) {
				if (isset($names[$row['name']])) throw new InvalidField('name','Choose a unique USM user name.');
				$names[$row['name']] = true;
			} else {
				$row['source'] = IpLiteral::parse($row['source'])->selector();
			}
			$results[] = $row + ['credential'=>$ref];
		}
		return $results;
	}

	public function record(): array {
		return ['general'=>$this->general,'host'=>$this->host,'devices'=>$this->devices,'users'=>$this->users,'communities'=>$this->communities];
	}

	public function write(DOMDocument $doc): void {
		self::section($doc,true)->textContent = json_encode($this->record(),JSON_THROW_ON_ERROR);
	}

	public function requireBindings(DOMDocument $doc): void {
		if (!$this->general['enabled']) return;
		if (AgentBindings::resolve($this->general['bindings'],AgentBindings::choices($doc)) !== $this->devices) {
			throw new InvalidField('bindings','A selected interface moved. Review and save its address again.');
		}
		if (!$this->users && !$this->communities) throw new \DomainException('Configure a read-only polling user or community before applying.');
	}

	public function snapshot(array $choices): array {
		$public = static function (array $row): array { unset($row['credential']); return $row; };
		return ['general'=>$this->general,'host'=>$this->host,'users'=>array_map($public,$this->users),'communities'=>array_map($public,$this->communities),
			'availableBindings'=>$choices,'revision'=>hash('sha256',json_encode([$this->record(),$choices],JSON_THROW_ON_ERROR))];
	}
}
