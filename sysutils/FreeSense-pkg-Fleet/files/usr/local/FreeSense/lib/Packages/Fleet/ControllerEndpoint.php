<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\XmlFields;
use FreeSense\Fleet\OverlayPlan;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;
use FreeSense\Validation\InvalidField;

final readonly class ControllerEndpoint {
	private function __construct(public string $device, public string $address, public int $prefix, public string $peer, public int $port,
		public bool $overlay, public int $tunnelPort) {}

	private static function row(DOMDocument $doc): ?DOMElement {
		$rows=(new DOMXPath($doc))->query('/freesense/fleetcontroller');
		if ($rows->length>1) throw new \InvalidArgumentException('Ambiguous Fleet controller endpoint.');
		return $rows->item(0);
	}

	public static function propose(DOMDocument $doc, string $peer, int $port, bool $overlay = false, int $tunnelPort = OverlayPlan::DEFAULT_PORT): self {
		$lan=InterfaceBinding::forRole($doc,'lan');
		[$address,$prefix]=$lan->configuredStaticIpv4();
		if ($port<1024 || $port>65535) throw new InvalidField('port','Choose an enrollment port from 1024 to 65535.');
		if ($tunnelPort < 1 || $tunnelPort > 65535) throw new InvalidField('tunnelPort','Choose a WireGuard UDP port from 1 to 65535.');
		$peers = array_map('trim', explode(',', $peer));
		if (count($peers) > 256 || count(array_unique($peers)) !== count($peers)) throw new InvalidField('peer','Choose up to 256 distinct LAN clients.');
		foreach ($peers as $client) {
			if (!TextFormat::Ipv4Unicast->accepts($client)) throw new InvalidField('peer','Enter individual IPv4 addresses separated by commas.');
			try { LanManagement::validateNetwork($lan->device,$address,(int)$prefix,$client,$port); }
			catch (\InvalidArgumentException) { throw new InvalidField('peer','Each client must be a usable host on the assigned LAN.'); }
		}
		return new self($lan->device,$address,(int)$prefix,implode(',', $peers),$port,$overlay,$tunnelPort);
	}

	public function peers(): array { return explode(',', $this->peer); }

	public function authority(): string { return $this->address.':'.$this->port; }

	public static function read(DOMDocument $doc): ?self {
		$row=self::row($doc); if ($row===null) return null;
		$fields=[];
		foreach (XmlFields::elements($row) as $field) {
			if (array_key_exists($field->tagName,$fields)) throw new \InvalidArgumentException('Duplicate Fleet controller setting.');
			$fields[$field->tagName]=XmlFields::text($field);
		}
		$ep=self::propose($doc,$fields['peer'] ?? '',(int)($fields['port'] ?? 0),isset($fields['overlay']),(int)($fields['wg_port'] ?? OverlayPlan::DEFAULT_PORT));
		if ($fields!==$ep->fields()) throw new \DomainException('Fleet controller LAN binding changed. Review the listener.');
		return $ep;
	}

	private function fields(): array {
		$fields = ['device'=>$this->device,'address'=>$this->address,'prefix'=>(string)$this->prefix,'peer'=>$this->peer,'port'=>(string)$this->port];
		if ($this->overlay) $fields['overlay'] = 'yes';
		if ($this->tunnelPort !== OverlayPlan::DEFAULT_PORT) $fields['wg_port'] = (string)$this->tunnelPort;
		return $fields;
	}

	public static function revision(DOMDocument $doc): string {
		$row=self::row($doc);
		$lan=(new DOMXPath($doc))->query('/freesense/interfaces/lan')->item(0);
		return hash('sha256',($row===null?'':$doc->saveXML($row))."\0".($lan===null?'':$doc->saveXML($lan)));
	}

	public static function save(DOMDocument $doc, string $revision, bool $enabled, string $peer, int $port, bool $overlay = false, int $tunnelPort = OverlayPlan::DEFAULT_PORT): void {
		if (!hash_equals(self::revision($doc),$revision)) throw new \DomainException('The Fleet endpoint or LAN changed.');
		$settings=$enabled?self::propose($doc,$peer,$port,$overlay,$tunnelPort):null;
		self::row($doc)?->remove();
		if ($settings===null) return;
		$row=$doc->documentElement->appendChild($doc->createElement('fleetcontroller'));
		foreach ($settings->fields() as $key=>$value) $row->appendChild($doc->createElement($key,$value));
	}

	public function requirePermit(SavedCandidate $active,array $devices): void {
		if ($active->pfOptions->filterDisabled) throw new ActivationConflict('Enable and confirm the System firewall before starting Fleet.');
		InterfaceBinding::requireLinkFlags($devices,$this->device);
		InterfaceBinding::requireStaticIpv4($devices,$this->device,$this->address,$this->prefix);
		$owners=[];
		foreach ($devices as $name=>$device) foreach ($device['inet'] ?? [] as $addr) if ($addr['address']===$this->address) $owners[]=$name;
		if ($owners!==[$this->device] || $active->lanDevice!==$this->device) throw new ActivationConflict('The configured Fleet address must belong only to the reviewed LAN.');
		foreach ($this->peers() as $client) {
			$this->requireFlow($active,'tcp',$this->port,$client);
			if ($this->overlay) $this->requireFlow($active,'udp',$this->tunnelPort,$client);
		}
	}

	private function requireFlow(SavedCandidate $active, string $protocol, int $port, string $client): void {
		// Floating and group stages can precede the ordinary LAN decision regardless of XML ordering.
		$tables=$active->input()['tables'] ?? [];
		foreach ($active->rules as $rule) {
			if (!$this->mayMatch($rule,$tables,$protocol,$port,$client)) continue;
			$floating=($rule['traffic'] ?? null)==='floating';
			$group=\FreeSense\Firewall\GroupLinks::validSelector($rule['interface'] ?? '');
			if (!$floating && !$group) continue;
			$roles=$floating?($rule['interfaces'] ?? []):[$rule['interface']];
			$onLan=$roles===[] || array_any($roles,static fn($role)=>$role==='lan' || isset($active->groups?->input[$role]['lan']));
			if ($onLan && (!$floating || ($rule['direction'] ?? 'any')!=='out')) throw new ActivationConflict(
				'An overlapping floating or grouped rule can decide this Fleet connection before the LAN permit.');
		}
		foreach ($active->rules as $rule) {
			if (($rule['interface'] ?? 'lan')!=='lan' || isset($rule['traffic']) || !$this->mayMatch($rule,$tables,$protocol,$port,$client)) continue;
			$fields=array_diff_key($rule,array_flip(['id','description','log','family','interface']));
			if (($rule['family'] ?? 'inet')==='inet' && ($fields['action'] ?? null)==='pass' && ($fields['protocol'] ?? null)===$protocol
				&& ($fields['source'] ?? null)===$client && ($fields['destination'] ?? null)===$this->address
				&& ($fields['destination_port'] ?? null)===$port && count($fields)===5) return;
			break;
		}
		throw new ActivationConflict('Confirm a LAN rule permitting ' . strtoupper($protocol) . ' from the selected peer to the controller address on port ' . $port . ' before overlapping rules.');
	}

	private function mayMatch(array $rule,array $tables,string $protocol,int $port,string $client):bool {
		if (($rule['family'] ?? 'inet')!=='inet' || !in_array($rule['protocol'] ?? 'any',['any',$protocol,'tcp/udp'],true)) return false;
		foreach (['source'=>$client,'destination'=>$this->address] as $side=>$host) {
			$selector=$rule[$side];
			if ($selector==='any') continue;
			$literals=str_starts_with($selector,'@')?($tables[substr($selector,1)] ?? null):[$selector];
			if ($literals!==null && !array_any($literals,static fn(string $literal)=>IpLiteral::parse($literal)?->overlaps(IpLiteral::parse($host)) !== false)) return false;
		}
		return !isset($rule['destination_port']) || ($rule['destination_port']<=$port && ($rule['destination_port_end'] ?? $rule['destination_port'])>=$port);
	}
}
