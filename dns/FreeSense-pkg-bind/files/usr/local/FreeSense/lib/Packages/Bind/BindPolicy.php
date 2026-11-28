<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Bind;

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

/** Validated authoritative primary DNS, including ordered client views and immutable listener assignments. */
final readonly class BindPolicy {
	private const array DEFAULTS = ['enabled'=>false,'ipVersion'=>'both','roles'=>[],'port'=>53,'hideVersion'=>false];
	private const array LIMITS = ['acls'=>32,'views'=>16,'zones'=>32];
	private const array OPERATIONS = ['acls'=>'saveAcl','views'=>'saveView','zones'=>'saveZone'];
	private const int MAX_BYTES = 524288;

	private function __construct(public array $general, public array $listeners, public array $acls,
		public array $views, public array $zones) {}

	public static function validate(string $operation,array $fields): array {
		static $registration;
		$registration ??= PackageRegistration::installed(dirname(__DIR__,4))['bind'] ?? throw new \RuntimeException('BIND form registration is unavailable.');
		return $registration->draftFields($operation,$fields);
	}

	private static function section(DOMDocument $doc,bool $create=false): ?DOMElement {
		$parent=$doc->documentElement;
		foreach (['installedpackages','bind'] as $name) {
			$child=XmlFields::child($parent,$name);
			if (!$create && $child===null) return null;
			$parent=$child ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section=self::section($doc);
		if ($section===null) return new self(self::DEFAULTS,[],[],[],[]);
		$object=JsonInput::decode(XmlFields::text($section),self::MAX_BYTES);
		if (!$object instanceof \stdClass || !($object->general ?? null) instanceof \stdClass) throw new InvalidArgumentException('Invalid BIND configuration structure.');
		$record=get_object_vars($object);
		$record['general']=get_object_vars($object->general);
		foreach (['listeners','acls','views','zones'] as $field) {
			if (!is_array($record[$field] ?? null)) throw new InvalidArgumentException('Expected an ordered BIND catalog.');
			$record[$field]=array_map(static fn(mixed $row): array => $row instanceof \stdClass
				? get_object_vars($row) : throw new InvalidArgumentException('Expected a BIND catalog entry.'),$record[$field]);
		}
		return self::fromRecord($record);
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || count($record)!==5) throw new InvalidArgumentException('Invalid BIND policy record.');
		foreach (['general','listeners','acls','views','zones'] as $key) {
			if (!is_array($record[$key] ?? null)) throw new InvalidArgumentException('Invalid BIND policy section.');
		}
		$general=self::validate('saveGeneral',$record['general']);
		$listeners=self::recordedListeners($general,$record['listeners']);
		$acls=self::catalog('acls',$record['acls']);
		$views=self::catalog('views',$record['views']);
		$zones=self::catalog('zones',$record['zones']);
		$aclIds=array_column($acls,'id');
		foreach ($views as $view) {
			if (array_diff($view['matchAcls'],$aclIds)) throw new InvalidField('matchAcls','A view refers to an unavailable client ACL.');
		}
		$viewIds=array_column($views,'id');
		$owners=[];
		$count=0;
		foreach ($zones as $zone) {
			if (array_diff($zone['views'],$viewIds)) throw new InvalidField('views','A zone refers to an unavailable view.');
			foreach ($zone['views'] as $view) {
				if (isset($owners[$view][$zone['name']])) throw new InvalidField('name','This zone name already belongs to the selected view.');
				$owners[$view][$zone['name']]=true;
			}
			$count+=count($zone['records']);
		}
		if ($count>512) throw new InvalidField('records','Store at most 512 explicit authoritative records.');
		return new self($general,$listeners,$acls,$views,$zones);
	}

	private static function catalog(string $field,array $input): array {
		if (!array_is_list($input) || count($input)>self::LIMITS[$field]) throw new InvalidField($field,'The catalog exceeds the row limit.');
		$ids=$names=$result=[];
		foreach ($input as $row) {
			if (!is_array($row) || !isset($row['id'])) throw new InvalidArgumentException('A saved BIND row must have an identifier.');
			$row=self::validate(self::OPERATIONS[$field],$row);
			if (isset($ids[$row['id']])) throw new InvalidArgumentException('Duplicate BIND row identifier.');
			$ids[$row['id']]=true;
			if ($field==='zones') {
				$result[]=BindZone::normalize($row);
				continue;
			}
			$name=strtolower($row['name']);
			if (isset($names[$name])) throw new InvalidField('name','Choose a unique name for this catalog.');
			$names[$name]=true;
			if ($field==='acls') {
				$seen=[];
				foreach ($row['entries'] as &$entry) {
					$entry['source']=IpLiteral::parse($entry['source'])->selector();
					if (isset($seen[$entry['source']])) throw new InvalidField('entries','Enter each client address or subnet once.');
					$seen[$entry['source']]=true;
				}
				unset($entry);
			}
			$result[]=$row;
		}
		return $result;
	}

	private static function recordedListeners(array $general,array $rows): array {
		if (!array_is_list($rows) || count($rows)>32) throw new InvalidField('roles','Invalid BIND listener set.');
		$seen=$devices=$families=$result=[];
		foreach ($rows as $row) {
			if (!is_array($row) || count($row)!==4 || !is_string($row['device'] ?? null) || !InterfaceBinding::validDevice($row['device'])
				|| !in_array($row['role'] ?? null,$general['roles'],true) || !is_string($row['address'] ?? null) || !TextFormat::RoutedHost->accepts($row['address'])) {
				throw new InvalidField('roles','Invalid BIND listener address or assignment.');
			}
			$ip=IpLiteral::parse($row['address']);
			$family=$ip->version()===4 ? 'ipv4' : 'ipv6';
			$address=$ip->selector();
			$role=$row['role'];
			if (($row['family'] ?? null)!==$family || !in_array($general['ipVersion'],['both',$family],true)
				|| isset($seen[$address]) || isset($families[$role][$family]) || ($devices[$role] ?? $row['device'])!==$row['device']) {
				throw new InvalidField('roles','The address family or ownership of a BIND listener is ambiguous.');
			}
			$seen[$address]=$families[$role][$family]=true;
			$devices[$role]=$row['device'];
			$result[]=['role'=>$role,'device'=>$row['device'],'family'=>$family,'address'=>$address];
		}
		if (array_keys($devices)!==$general['roles'] || count(array_unique($devices))!==count($devices)) {
			throw new InvalidField('roles','Each selected role requires its own static address and assigned device.');
		}
		return $result;
	}

	public static function resolve(array $general,array $choices): array {
		$rows=[];
		foreach ($general['roles'] as $role) {
			foreach ($choices as $choice) {
				if ($role!==$choice['role'] || !in_array($general['ipVersion'],['both',$choice['family']],true)) continue;
				unset($choice['label']);
				$rows[]=$choice;
			}
		}
		return self::recordedListeners($general,$rows);
	}

	public function requireBindings(DOMDocument $doc): void {
		if (!$this->general['enabled']) return;
		if (self::resolve($this->general,InterfaceBinding::internalListenerAddresses($doc))!==$this->listeners) {
			throw new InvalidField('roles','A listener address or device changed. Review and save the BIND settings.');
		}
		if (!array_any($this->zones,static fn(array $zone): bool=>$zone['enabled'])) {
			throw new \DomainException('Enable at least one authoritative zone before applying BIND.');
		}
	}

	public function record(): array {
		return ['general'=>$this->general,'listeners'=>$this->listeners,'acls'=>$this->acls,'views'=>$this->views,'zones'=>$this->zones];
	}

	public function write(DOMDocument $doc): void {
		$text=json_encode($this->record(),JSON_THROW_ON_ERROR);
		if (strlen($text)>self::MAX_BYTES) throw new InvalidArgumentException('The saved DNS catalog exceeds its size limit.');
		self::section($doc,true)->textContent=$text;
	}

	public function snapshot(array $choices): array {
		return $this->record()+['availableBindings'=>$choices,'revision'=>hash('sha256',json_encode([$this->record(),$choices],JSON_THROW_ON_ERROR))];
	}
}
