<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MulticastBridge;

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

/** Own the saved multicast channels and expose their approved interface bindings to the operator. */
final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$path = new DOMXPath($doc);
		$node = $doc->documentElement;
		foreach (['installedpackages','mcastbridge','catalog'] as $name) {
			$matches = $path->query("./*[local-name()='$name']", $node);
			$entry = $matches->item(0);
			if ($matches->length > 1 || $entry?->namespaceURI !== null || $entry?->hasAttributes()) {
				throw new InvalidArgumentException('Ambiguous multicast bridge configuration.');
			}
			if ($entry === null && !$create) {
				return null;
			}
			$node = $entry ?? $node->appendChild($doc->createElement($name));
		}
		return $node;
	}

	public static function catalog(DOMDocument $doc): ChannelCatalog {
		$node = self::section($doc);
		return $node === null ? new ChannelCatalog() : ChannelCatalog::decode(XmlFields::text($node));
	}

	private static function snapshot(DOMDocument $doc, ChannelCatalog $catalog): array {
		$data = $catalog->data();
		$roles = InterfaceBinding::internalAssignments($doc);
		$revision = hash('sha256', json_encode([$data, $roles], JSON_THROW_ON_ERROR));
		foreach ($data['channels'] as $index => $row) {
			$bindings = [];
			foreach ($row['devices'] as $role => $device) {
				$bindings[] = strtoupper($role) . ' (' . $device . ')';
			}
			$data['channels'][$index]['bindings'] = $bindings;
		}
		return $data + ['revision'=>$revision, 'availableRoles'=>array_keys($roles), 'roleDevices'=>$roles, 'collection'=>[
			'name'=>'channels', 'title'=>'Bridges', 'editTitle'=>'Bridge settings', 'createLabel'=>'Add bridge', 'itemLabel'=>'bridge',
			'copyReset'=>['id'=>0, 'port'=>''], 'generalFields'=>['enabled'=>'Enabled','igmp'=>'IGMP Querier Mode','mld'=>'MLD Querier Mode'],
			'columns'=>['enabled'=>'Enabled','port'=>'UDP port','ipv4'=>'IPv4 Address','ipv6'=>'IPv6 Address',
				'inbound'=>'Inbound','outbound'=>'Outbound','static_inbound'=>'Static inbound','static_outbound'=>'Static outbound',
				'bindings'=>'Approved devices','description'=>'Description'],
			'defaults'=>['id'=>0,'enabled'=>true,'description'=>'','inbound'=>[],'outbound'=>[],'static_inbound'=>[],'static_outbound'=>[]],
			'edit'=>'channel', 'remove'=>'remove', 'general'=>'settings', 'apply'=>'apply',
		]];
	}

	public function values(): array {
		$doc = $this->store->document();
		return self::snapshot($doc, self::catalog($doc));
	}

	/** The central package router authenticates and passes the locked document for each mutation. */
	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$catalog = self::catalog($doc);
		$current = self::snapshot($doc, $catalog);
		if (($fields['revision'] ?? null) !== $current['revision']) {
			throw new DomainException('The multicast channels or assigned interfaces changed. Refresh before continuing.');
		}
		unset($fields['revision']);
		switch ($operation) {
			case 'settings':
				$catalog->settings($fields);
				break;
			case 'channel':
				$catalog->save($fields, $doc);
				break;
			case 'remove':
				$catalog->remove($fields);
				break;
			case 'apply':
				if ($fields !== []) {
					throw new InvalidArgumentException('Only the saved revision is accepted when applying multicast channels.');
				}
				LocalAdministrator::requireFreeBsd();
				(new BridgeService())->apply($doc, $catalog);
				return $current;
			default:
				throw new InvalidArgumentException('Unknown multicast bridge operation.');
		}
		$next = self::snapshot($doc, $catalog);
		if ($next['revision'] !== $current['revision']) {
			$bytes = $catalog->encode();
			self::section($doc, true)->textContent = $bytes;
		}
		return $next;
	}

	/** Boot and local service events reconcile the settings that were saved under the same configuration lock. */
	public function reconcile(BridgeService $service, ?string $revision = null): array {
		return $this->store->withLockedDocument(static function (DOMDocument $doc) use ($service, $revision): array {
			try {
				$catalog = self::catalog($doc);
				$snapshot = self::snapshot($doc, $catalog);
			} catch (\Throwable $error) {
				$service->stop();
				throw $error;
			}
			if ($revision !== null && $revision !== $snapshot['revision']) {
				throw new DomainException('The saved multicast bridge configuration changed.');
			}
			$service->apply($doc, $catalog);
			return $snapshot;
		});
	}
}
