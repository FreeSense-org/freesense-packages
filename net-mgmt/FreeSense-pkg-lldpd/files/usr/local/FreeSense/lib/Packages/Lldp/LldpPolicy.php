<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\{JsonInput,XmlFields};
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\{InterfaceBinding, InterfaceSnapshot};
use FreeSense\Validation\{InvalidField,TextFormat};
use InvalidArgumentException;
use RuntimeException;
use stdClass;

final readonly class LldpPolicy {
	private const array DEFAULTS = ['enable'=>false, 'receiveonly'=>false, 'agentx'=>false, 'interfaces'=>['lan'],
		'chassis'=>'lan', 'management'=>'lan', 'lldp_proto'=>'active', 'cdp_proto'=>'disabled',
		'edp_proto'=>'disabled', 'fdp_proto'=>'disabled', 'ndp_proto'=>'disabled'];

	private function __construct(public array $fields, public ?array $bindings) {}

	private static function validate(array $fields): array {
		$page = PackageRegistration::installed(dirname(__DIR__,4))['lldp-settings'] ?? throw new RuntimeException('LLDP settings registration is unavailable.');
		$values = $page->draftFields('save', $fields);
		LldpProtocols::arguments($values);
		return $values;
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$node = $doc->documentElement;
		foreach (['installedpackages','lldpd','config'] as $name) {
			$next = XmlFields::child($node, $name);
			if ($next === null && !$create) return null;
			$node = $next ?? $node->appendChild($doc->createElement($name));
		}
		return $node;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) return new self(self::DEFAULTS,null);
		$values = [];
		foreach (XmlFields::elements($section) as $element) {
			if (!in_array($element->tagName,['settings','bindings'],true) || isset($values[$element->tagName])) throw new InvalidArgumentException('Unexpected saved LLDP configuration.');
			$values[$element->tagName] = XmlFields::text($element);
		}
		if (!isset($values['settings'],$values['bindings'])) throw new InvalidArgumentException('Incomplete saved LLDP configuration.');
		$fields = JsonInput::decode($values['settings'],8192);
		if (!$fields instanceof stdClass) throw new InvalidArgumentException('Invalid saved LLDP settings.');
		JsonInput::decode($values['bindings'],16384);
		$bindings = json_decode($values['bindings'],true,flags:JSON_THROW_ON_ERROR);
		return self::fromRecord(['settings'=>get_object_vars($fields),'bindings'=>$bindings]);
	}

	public function record(): array {
		return ['settings'=>$this->fields,'bindings'=>$this->bindings];
	}

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || array_keys($record)!==['settings','bindings'] || !is_array($record['settings'])) throw new InvalidArgumentException('Invalid LLDP approval.');
		$fields = self::validate($record['settings']);
		$bindings = $record['bindings'];
		if ($fields['enable']) {
			self::requireRecord($fields,$bindings);
		} elseif ($bindings !== null) {
			throw new InvalidArgumentException('Disabled LLDP has no approved interfaces.');
		}
		return new self($fields,$bindings);
	}

	private static function requireRecord(array $fields, mixed $bindings): void {
		if (!is_array($bindings) || array_keys($bindings)!==['ports','chassis','management'] || !is_array($bindings['ports']) || array_keys($bindings['ports'])!==$fields['interfaces']) {
			throw new InvalidArgumentException('Invalid LLDP interface selection.');
		}
		$links = $bindings['ports'];
		if ($fields['receiveonly']) {
			if ($bindings['chassis']!==null || $bindings['management']!==null) throw new InvalidArgumentException('Receive-only LLDP cannot advertise a chassis address.');
		} else {
			$links[] = $bindings['chassis'];
			$management = $bindings['management'];
			if (!is_array($management) || array_keys($management)!==['device','addresses'] || !is_string($management['device']) || !InterfaceBinding::validDevice($management['device'])
				|| !is_array($management['addresses']) || !array_is_list($management['addresses']) || count($management['addresses'])<1 || count($management['addresses'])>2) {
				throw new InvalidArgumentException('Invalid LLDP management binding.');
			}
			foreach ($management['addresses'] as $address) {
				if (!is_string($address) || !TextFormat::RoutedHost->accepts($address)) throw new InvalidArgumentException('Invalid LLDP management address.');
			}
		}
		foreach ($links as $link) {
			if (!is_array($link) || array_keys($link)!==['device','mac'] || !is_string($link['device']) || !InterfaceBinding::validDevice($link['device'])
				|| !is_string($link['mac']) || !TextFormat::DhcpMac->accepts($link['mac'])) throw new InvalidArgumentException('Invalid saved LLDP Ethernet binding.');
		}
	}

	private function snapshot(DOMDocument $doc): array {
		$roles = InterfaceBinding::selectableBindings($doc);
		$context = array_map(static fn(InterfaceBinding $binding): array =>
			[$binding->device,$binding->field('ipaddr'),$binding->field('ipaddrv6')],$roles);
		$revision = hash('sha256',json_encode([$this->fields,$this->bindings,$context],JSON_THROW_ON_ERROR));
		return $this->fields + ['revision'=>$revision,'availableRoles'=>array_keys($roles),
			'roleDevices'=>array_map(static fn(InterfaceBinding $binding): string => $binding->device,$roles),'approved'=>$this->bindings];
	}

	public static function draft(DOMDocument $doc): array {
		return self::fromDocument($doc)->snapshot($doc);
	}

	public static function save(DOMDocument $doc,string $revision,array $fields,?InterfaceSnapshot $links = null): array {
		$before = self::draft($doc);
		if (!hash_equals($before['revision'],$revision)) throw new DomainException('LLDP settings or interface assignments changed. Refresh and review again.');
		$fields = self::validate($fields);
		$bindings = null;
		if ($fields['enable']) {
			if ($links === null) throw new InvalidField('interfaces','A current interface snapshot is required to enable LLDP.');
			$bindings = LldpLinks::review($doc,$fields,$links);
		}
		$after = (new self($fields,$bindings))->snapshot($doc);
		if ($before['revision']===$after['revision']) return $before;
		$section = self::section($doc,true);
		$children = [];
		foreach (['settings'=>$fields,'bindings'=>$bindings] as $name=>$value) {
			$child = $doc->createElement($name);
			$child->appendChild($doc->createTextNode(json_encode($value,JSON_THROW_ON_ERROR)));
			$children[] = $child;
		}
		$section->replaceChildren(...$children);
		return $after;
	}

	/** Produce an argument vector only when the observed links still match the reviewed selection. */
	public function arguments(DOMDocument $doc,InterfaceSnapshot $links): array {
		if (!$this->fields['enable']) return [];
		if (LldpLinks::review($doc,$this->fields,$links)!==$this->bindings) throw new DomainException('LLDP interface bindings changed. Review the selected links and save again.');
		return $this->approvedArguments();
	}

	/** For process identification or an already validated launch. */
	public function approvedArguments(): array {
		if (!$this->fields['enable']) return [];
		$args = LldpProtocols::arguments($this->fields);
		array_push($args,'-I',implode(',',array_column($this->bindings['ports'],'device')));
		if ($this->fields['receiveonly']) {
			$args[] = '-r';
		} else {
			array_push($args,'-C',$this->bindings['chassis']['device'],'-m',implode(',',$this->bindings['management']['addresses']));
		}
		if ($this->fields['agentx']) $args[] = '-x';
		return $args;
	}
}
