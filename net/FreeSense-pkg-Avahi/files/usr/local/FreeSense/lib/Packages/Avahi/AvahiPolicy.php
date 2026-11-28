<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Avahi;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\MdnsConfiguration;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use stdClass;

final readonly class AvahiPolicy {
	private function __construct(public array $fields, public array $bindings) {}

	private static function validate(array $fields): array {
		return PackageRegistration::installed(dirname(__DIR__, 4))['avahi']->draftFields('save', $fields);
	}

	private static function defaults(): array {
		return ['enabled' => false, 'carp' => 'none', 'action' => 'allow', 'roles' => ['lan'], 'disable_ipv4' => false,
			'disable_ipv6' => false, 'reflection' => false, 'filters' => [], 'publishing' => false, 'publish_addresses' => false,
			'publish_hinfo' => false, 'publish_workstation' => false, 'publish_domain' => false, 'publish_ipv4_aaaa' => false,
			'publish_ipv6_a' => false];
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$node = $doc->documentElement;
		$xpath = new DOMXPath($doc);
		foreach (['installedpackages', 'avahi', 'config'] as $name) {
			$list = $xpath->query("./*[local-name()='$name']", $node);
			$next = $list->item(0);
			if ($list->length > 1 || $next?->namespaceURI !== null || $next?->hasAttributes()) {
				throw new InvalidArgumentException('Ambiguous Avahi configuration.');
			}
			if ($next === null && !$create) {
				return null;
			}
			$node = $next ?? $node->appendChild($doc->createElement($name));
		}
		return $node;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$node = self::section($doc);
		if ($node === null) {
			return new self(self::validate(self::defaults()), []);
		}
		$options = JsonInput::decode(XmlFields::optionalText($node, 'options') ?? '', 32768);
		$bindings = JsonInput::decode(XmlFields::optionalText($node, 'bindings') ?? '', 16384);
		if (!$options instanceof stdClass || !$bindings instanceof stdClass || property_exists($options, 'enabled') || property_exists($options, 'reflection')) {
			throw new InvalidArgumentException('Invalid saved Avahi settings.');
		}
		foreach ($bindings as $role => $device) {
			if (!InterfaceBinding::validInternalRole($role) || !is_string($device) || !InterfaceBinding::validDevice($device)) {
				throw new InvalidArgumentException('Invalid saved Avahi interface binding.');
			}
		}
		$fields = ['enabled' => MdnsConfiguration::flag($node, 'enable'), 'reflection' => MdnsConfiguration::flag($node, 'reflection')] + get_object_vars($options);
		return new self(self::validate($fields), get_object_vars($bindings));
	}

	public static function draft(array $input, DOMDocument $doc): self {
		$fields = self::validate($input);
		return new self($fields, self::resolve($fields, $doc));
	}

	private static function resolve(array $f, DOMDocument $doc): array {
		if (!$f['enabled']) {
			return [];
		}
		if ($f['reflection'] && MdnsConfiguration::bridgeEnabled($doc)) {
			throw new InvalidField('reflection', 'Disable mDNS Bridge before enabling Avahi reflection.');
		}
		$available = InterfaceBinding::internalAssignments($doc);
		$selected = array_flip($f['roles']);
		if (array_diff_key($selected, $available)) {
			throw new InvalidField('roles', 'Select currently enabled internal interfaces.');
		}
		$effective = $f['action'] === 'allow' ? array_intersect_key($available, $selected) : array_diff_key($available, $selected);
		if (!$effective || ($f['reflection'] && count($effective) < 2)) {
			throw new InvalidField('roles', 'Select at least one internal interface for discovery, or two for reflection.');
		}
		// Avahi 0.8 reads configuration with a 256-byte C line buffer.
		if (count($effective) > 128 || strlen('allow-interfaces=' . implode(',', $effective)) > 255) {
			throw new InvalidField('roles', 'The selected device names exceed the native Avahi interface list limit.');
		}
		return $effective;
	}

	public function requireBindings(DOMDocument $doc): void {
		if (self::resolve($this->fields, $doc) !== $this->bindings) {
			throw new InvalidField('roles', 'Avahi interface bindings changed. Review the selected interfaces and save again.');
		}
	}

	public function write(DOMDocument $doc): void {
		$node = self::section($doc, true);
		$node->textContent = '';
		$values = ['enable' => $this->fields['enabled'] ? 'yes' : 'no', 'reflection' => $this->fields['reflection'] ? 'yes' : 'no',
			'options' => json_encode(array_diff_key($this->fields, ['enabled' => true, 'reflection' => true]), JSON_THROW_ON_ERROR),
			'bindings' => json_encode((object)$this->bindings, JSON_THROW_ON_ERROR)];
		foreach ($values as $name => $value) {
			$node->appendChild($doc->createElement($name))->appendChild($doc->createTextNode($value));
		}
	}

	public function family(): string {
		return $this->fields['disable_ipv4'] ? 'ipv6' : ($this->fields['disable_ipv6'] ? 'ipv4' : 'both');
	}

	public function configuration(): string {
		$f = $this->fields;
		if (!$f['enabled'] || !$this->bindings) {
			throw new InvalidArgumentException('A running Avahi policy requires reviewed internal interfaces.');
		}
		$yes = static fn(bool $value): string => $value ? 'yes' : 'no';
		$lines = ['[server]', 'allow-interfaces=' . implode(',', $this->bindings), 'allow-point-to-point=yes',
			'use-ipv4=' . $yes(!$f['disable_ipv4']), 'use-ipv6=' . $yes(!$f['disable_ipv6']), 'enable-dbus=no', 'cache-entries-max=0'];
		foreach (['hostname' => 'host-name', 'domain' => 'domain-name'] as $key => $option) {
			if (isset($f[$key])) {
				$lines[] = $option . '=' . $f[$key];
			}
		}
		array_push($lines, '[wide-area]', 'enable-wide-area=no', '[publish]', 'disable-publishing=' . $yes(!$f['publishing']), 'disable-user-service-publishing=yes');
		foreach (['publish_addresses' => 'publish-addresses', 'publish_hinfo' => 'publish-hinfo', 'publish_workstation' => 'publish-workstation',
			'publish_domain' => 'publish-domain', 'publish_ipv4_aaaa' => 'publish-aaaa-on-ipv4', 'publish_ipv6_a' => 'publish-a-on-ipv6'] as $key => $option) {
			$lines[] = $option . '=' . $yes($f['publishing'] && $f[$key]);
		}
		array_push($lines, '[reflector]', 'enable-reflector=' . $yes($f['reflection']));
		if ($f['reflection'] && $f['filters']) {
			$lines[] = 'reflect-filters=' . implode(',', $f['filters']);
		}
		return implode("\n", $lines) . "\n";
	}
}
