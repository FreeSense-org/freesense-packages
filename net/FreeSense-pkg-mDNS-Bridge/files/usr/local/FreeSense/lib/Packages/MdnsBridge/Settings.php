<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MdnsBridge;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\MdnsConfiguration;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/** Persist the optional bridge policy and reconcile only on an explicit apply or native service event. */
final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?BridgeService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$doc = $this->store->document();
		return self::snapshot($doc, self::policy($doc));
	}

	public static function policy(DOMDocument $doc): BridgePolicy {
		$packages = self::one($doc->documentElement, 'installedpackages');
		$node = $packages === null ? null : self::one($packages, 'mdnsbridge');
		if ($node === null) {
			return BridgePolicy::fromFields(['enabled' => false, 'roles' => [], 'family' => 'both', 'filterMode' => 'none', 'filters' => []]);
		}
		$values = [];
		foreach (XmlFields::elements($node) as $field) {
			$name = $field->tagName;
			if (array_key_exists($name, $values)) {
				throw new InvalidArgumentException('A saved mDNS bridge field is repeated.');
			}
			if ($name === 'roles' || $name === 'filters') {
				$list = [];
				foreach (XmlFields::elements($field) as $item) {
					if ($item->tagName !== ($name === 'roles' ? 'role' : 'name')) {
						throw new InvalidArgumentException('Unexpected entry in saved mDNS bridge settings.');
					}
					$list[] = XmlFields::text($item);
				}
				$values[$name] = $list;
			} else {
				$value = XmlFields::text($field);
				$values[$name] = $name === 'enabled'
					? match ($value) {
						'true' => true, 'false' => false,
						default => throw new InvalidArgumentException('Invalid saved mDNS enable flag.'),
					} : $value;
			}
		}
		return BridgePolicy::fromFields($values);
	}

	private static function one(DOMElement $parent, string $name): ?DOMElement {
		$nodes = (new DOMXPath($parent->ownerDocument))->query('./*[local-name()="' . $name . '"]', $parent);
		$element = $nodes->item(0);
		if ($nodes->length > 1 || ($element !== null && $element->namespaceURI !== null)) {
			throw new InvalidArgumentException('Ambiguous mDNS bridge configuration.');
		}
		return $element;
	}

	private static function snapshot(DOMDocument $doc, BridgePolicy $policy): array {
		$roles = InterfaceBinding::internalAssignments($doc);
		$fields = $policy->fields();
		$revision = hash('sha256', json_encode([$fields, $roles, MdnsConfiguration::avahiReflects($doc)], JSON_THROW_ON_ERROR));
		return $fields + ['revision' => $revision, 'availableRoles' => array_keys($roles)];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'] ?? null;
		unset($fields['revision']);
		if (!is_string($revision)) {
			throw new InvalidArgumentException('Refresh to obtain the current bridge revision.');
		}
		if ($operation === 'apply' && $fields === []) {
			LocalAdministrator::requireFreeBsd();
			return $this->apply($doc, $this->service ?? new BridgeService(), $revision);
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown mDNS bridge operation.');
		}
		$before = self::snapshot($doc, self::policy($doc));
		if ($before['revision'] !== $revision) {
			throw new DomainException('The saved bridge settings or local interfaces changed.');
		}
		$policy = BridgePolicy::fromFields($fields);
		$policy->requireConfiguration($doc);
		$after = self::snapshot($doc, $policy);
		if ($after['revision'] === $revision) {
			return $after;
		}
		$packages = self::one($doc->documentElement, 'installedpackages') ?? $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		$node = $doc->createElement('mdnsbridge');
		foreach ($policy->fields() as $name => $value) {
			$field = $node->appendChild($doc->createElement($name));
			if (is_array($value)) {
				foreach ($value as $item) {
					$field->appendChild($doc->createElement($name === 'roles' ? 'role' : 'name', $item));
				}
			} else {
				$field->appendChild($doc->createTextNode(is_bool($value) ? ($value ? 'true' : 'false') : $value));
			}
		}
		$current = self::one($packages, 'mdnsbridge');
		if ($current !== null) {
			$packages->replaceChild($node, $current);
		} else {
			$packages->appendChild($node);
		}
		return $after;
	}

	public function reconcile(BridgeService $service, ?string $revision = null): array {
		return $this->store->withLockedDocument(fn(DOMDocument $doc): array => $this->apply($doc, $service, $revision));
	}

	private function apply(DOMDocument $doc, BridgeService $service, ?string $revision): array {
		try {
			$policy = self::policy($doc);
			$current = self::snapshot($doc, $policy);
		} catch (InvalidArgumentException|\RuntimeException $error) {
			$service->stop();
			throw $error;
		}
		if ($revision !== null && $revision !== $current['revision']) {
			throw new DomainException('The saved bridge settings or local interfaces changed.');
		}
		$service->apply($policy, $doc);
		return $current;
	}
}
