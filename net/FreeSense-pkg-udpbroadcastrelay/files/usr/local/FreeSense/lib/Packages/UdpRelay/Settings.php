<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\UdpRelay;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/** The package router and rc service read the same revisioned desired settings. */
final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function child(DOMElement $parent, string $name): ?DOMElement {
		$nodes = (new DOMXPath($parent->ownerDocument))->query('./*[local-name()=' . DOMXPath::quote($name) . ']', $parent);
		$node = $nodes->item(0);
		if ($nodes->length > 1 || ($node !== null && $node->namespaceURI !== null)) {
			throw new InvalidArgumentException('Ambiguous UDP relay configuration.');
		}
		return $node;
	}

	public static function catalog(DOMDocument $doc): RelayCatalog {
		$packages = self::child($doc->documentElement, 'installedpackages');
		$node = $packages === null ? null : self::child($packages, 'udpbroadcastrelay');
		return $node === null ? new RelayCatalog() : RelayCatalog::decode(XmlFields::text($node));
	}

	private static function write(DOMDocument $doc, RelayCatalog $catalog): void {
		$packages = self::child($doc->documentElement, 'installedpackages')
			?? $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		$section = self::child($packages, 'udpbroadcastrelay') ?? $packages->appendChild($doc->createElement('udpbroadcastrelay'));
		$section->textContent = json_encode($catalog->data(), JSON_THROW_ON_ERROR);
	}

	private static function snapshot(DOMDocument $doc, RelayCatalog $catalog): array {
		$data = $catalog->data();
		$roles = InterfaceBinding::internalAssignments($doc);
		$revision = hash('sha256', json_encode([$data, $roles], JSON_THROW_ON_ERROR));
		// All operation references are resolved against the current caller's registered package grants.
		return $data + ['revision' => $revision, 'availableRoles' => array_keys($roles), 'roleDevices' => $roles, 'collection' => [
			'name' => 'instances', 'title' => 'Relay Instances', 'editTitle' => 'Instance Settings', 'createLabel' => 'Add New Instance',
			'columns' => ['id' => 'ID', 'enabled' => 'Enabled', 'port' => 'Port', 'roles' => 'Interfaces', 'devices' => 'Approved devices', 'description' => 'Description'],
			'defaults' => ['id' => 0, 'enabled' => true, 'description' => '', 'roles' => []],
			'edit' => 'instance', 'remove' => 'remove', 'general' => 'settings', 'apply' => 'apply',
		]];
	}

	public function values(): array {
		$doc = $this->store->document();
		return self::snapshot($doc, self::catalog($doc));
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$catalog = self::catalog($doc);
		$current = self::snapshot($doc, $catalog);
		if (($fields['revision'] ?? null) !== $current['revision']) {
			throw new DomainException('The relay catalog or assigned interfaces changed.');
		}
		unset($fields['revision']);
		switch ($operation) {
			case 'instance':
				$catalog->saveInstance($fields, $doc);
				break;
			case 'settings':
				$catalog->enabled = $catalog->fields($operation, $fields)['enabled'];
				break;
			case 'remove':
				$catalog->remove($catalog->fields($operation, $fields)['id']);
				break;
			case 'apply':
				$catalog->fields($operation, $fields);
				LocalAdministrator::requireFreeBsd();
				(new RelayService())->apply($doc, $catalog);
				return $current;
			default:
				throw new InvalidArgumentException('Unknown relay operation.');
		}
		$next = self::snapshot($doc, $catalog);
		if ($next['revision'] !== $current['revision']) {
			self::write($doc, $catalog);
		}
		return $next;
	}

	public function reconcile(RelayService $service): void {
		$this->store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
			try {
				$catalog = self::catalog($doc);
			} catch (\Throwable $error) {
				$service->stop();
				throw $error;
			}
			$service->apply($doc, $catalog);
		});
	}
}
