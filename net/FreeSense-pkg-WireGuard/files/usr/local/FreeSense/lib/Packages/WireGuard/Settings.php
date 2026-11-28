<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use Closure;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationHistory;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;
use RuntimeException;
use stdClass;

/** Configuration mutations run inside the caller's ConfigurationStore edit transaction. */
final readonly class Settings {
	private IdentityStore $keys;

	public function __construct(private ConfigurationStore $store, ?IdentityStore $keys = null) {
		$this->keys = $keys ?? new IdentityStore($store->directory . '/wireguard-keys');
	}

	private static function section(DOMElement $parent, string $name): ?DOMElement {
		$list = (new DOMXPath($parent->ownerDocument))->query('./*[local-name()=' . DOMXPath::quote($name) . ']', $parent);
		$node = $list->item(0);
		if ($list->length > 1 || ($node !== null && ($node->namespaceURI !== null || $node->hasAttributes()))) {
			throw new InvalidArgumentException('Ambiguous WireGuard package configuration.');
		}
		return $node;
	}

	private static function catalog(DOMDocument $doc): TunnelCatalog {
		$packages = self::section($doc->documentElement, 'installedpackages');
		$node = $packages === null ? null : self::section($packages, 'wireguard');
		if ($node === null) {
			return TunnelCatalog::empty();
		}
		$data = JsonInput::decode(XmlFields::text($node), 131072);
		if (!$data instanceof stdClass || !is_array($data->peers ?? null) || !property_exists($data, 'tunnel')
			|| ($data->tunnel !== null && !$data->tunnel instanceof stdClass)) {
			throw new InvalidArgumentException('Invalid saved WireGuard configuration.');
		}
		$fields = get_object_vars($data);
		$fields['tunnel'] = $data->tunnel === null ? null : get_object_vars($data->tunnel);
		foreach ($data->peers as $index => $peer) {
			if (!$peer instanceof stdClass || !is_array($peer->allowedIps ?? null)) {
				throw new InvalidArgumentException('Invalid saved WireGuard peer configuration.');
			}
			$fields['peers'][$index] = get_object_vars($peer);
		}
		return TunnelCatalog::decode($fields);
	}

	/** The routing owner can offer this installed, enabled tunnel's assigned OPT without reading its identity store. */
	public static function routingPrefixes(DOMDocument $doc, string $role): array {
		$catalog = self::catalog($doc);
		$tunnel = $catalog->tunnel;
		if (!($tunnel['enabled'] ?? false) || $tunnel['role'] !== $role) return [];
		$topology = TunnelTopology::fromDocument($doc);
		if (!in_array($role, $topology->roles, true)) return [];
		try {
			$topology->requireTunnel($catalog);
		} catch (InvalidField) {
			return [];
		}
		return TunnelAddresses::prefixes($tunnel);
	}

	private static function write(DOMDocument $doc, TunnelCatalog $catalog): void {
		$packages = self::section($doc->documentElement, 'installedpackages')
			?? $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		$node = self::section($packages, 'wireguard') ?? $packages->appendChild($doc->createElement('wireguard'));
		$node->textContent = json_encode($catalog->data(), JSON_THROW_ON_ERROR);
	}

	private static function view(TunnelCatalog $catalog, TunnelTopology $topology, DOMDocument $doc): array {
		$bindings = ($catalog->usesIpv6() || array_column($catalog->peers, 'dynamic') || array_any($catalog->peers, TunnelCatalog::isNamed(...)))
			? [$topology->links, $topology->ipv6, $topology->routing6 !== null] : $topology->links;
		$revision = hash('sha256', json_encode([$catalog->data(), $bindings], JSON_THROW_ON_ERROR));
		$seconds = ($catalog->tunnel['trackSystem'] ?? false) ? \FreeSense\Firewall\Aliases\AliasResolutionInterval::snapshot($doc)['seconds']
			: ($catalog->tunnel['resolveInterval'] ?? TunnelCatalog::DEFAULT_INTERVAL);
		return ['revision'=>$revision, 'availableRoles'=>$topology->roles, 'effectiveResolveInterval'=>$seconds] + $catalog->publicData();
	}

	public function snapshot(DOMDocument $doc): array {
		return self::view(self::catalog($doc), TunnelTopology::fromDocument($doc), $doc);
	}

	private static function revision(mixed $expected, array $current): void {
		if (!is_string($expected) || !hash_equals($current['revision'], $expected)) {
			throw new DomainException('The WireGuard configuration or interface assignments changed. Refresh before continuing.');
		}
	}

	public function execute(string $operation, #[\SensitiveParameter] array $fields, DOMDocument $doc): array {
		$catalog = self::catalog($doc);
		$topology = TunnelTopology::fromDocument($doc);
		$old = self::view($catalog, $topology, $doc);
		self::revision($fields['revision'] ?? null, $old);
		unset($fields['revision']);
		$before = $catalog->data();
		$this->retire($catalog);
		$checkTopology = true;
		$commitKey = null;
		switch ($operation) {
			case 'tunnel':
				$previous = $catalog->tunnel;
				$clear = $fields['clearAdditional'] ?? false;
				if ((array_key_exists('clearAdditional', $fields) && !is_bool($fields['clearAdditional']))
					|| ($clear && array_key_exists('additionalAddress', $fields))) {
					throw new InvalidField('additionalAddress', 'Supply a second address or explicitly clear it.');
				}
				unset($fields['clearAdditional']);
				if (isset($previous['trackSystem'])) $fields += ['trackSystem'=>$previous['trackSystem']];
				if (isset($previous['resolveInterval'])) $fields += ['resolveInterval'=>$previous['resolveInterval']];
				if (!$clear && isset($previous['additionalAddress'])) $fields += ['additionalAddress'=>$previous['additionalAddress']];
				$values = TunnelCatalog::tunnelFields($fields);
				if ($previous === null) {
					if (!in_array($values['role'], $topology->roles, true)) {
						throw new InvalidField('role', 'Choose the OPT assignment of the tunnel device.');
					}
					$catalog->tunnel = $values;
					$topology->requireTunnel($catalog);
					$identity = ['id'=>bin2hex(random_bytes(16))] + $this->keys->createIdentity();
				} else {
					$identity = array_intersect_key($previous, array_flip(['id','keyRef','publicKey']));
					// Disabling an existing instance remains possible after a System assignment change.
					$checkTopology = $values['enabled'] || $values !== array_replace(array_intersect_key($previous, $values), ['enabled'=>false]);
				}
				$catalog->tunnel = $values + $identity;
				break;
			case 'peer':
				$commitKey = $this->peer($catalog, $fields);
				break;
			case 'setPeerEnabled':
				$id = $fields['id'] ?? null;
				if (!is_string($id) || !isset($catalog->peers[$id])) {
					throw new InvalidField('id', 'Choose an existing peer.');
				}
				if (count($fields) !== 2 || !is_bool($fields['enabled'] ?? null)) {
					throw new InvalidField('enabled', 'Choose whether to enable the peer.');
				}
				$catalog->peers[$id]['enabled'] = $fields['enabled'];
				$checkTopology = $fields['enabled'];
				break;
			case 'removePeer':
				if (array_keys($fields) !== ['id'] || !is_string($fields['id']) || !isset($catalog->peers[$fields['id']])) {
					throw new InvalidField('id', 'Choose an existing peer.');
				}
				unset($catalog->peers[$fields['id']]);
				$checkTopology = false;
				break;
			case 'resolution':
				if (array_diff_key($fields, ['trackSystem'=>true,'resolveInterval'=>true]) || !is_bool($fields['trackSystem'] ?? false)) {
					throw new InvalidField('trackSystem','Choose whether to follow the System alias resolver interval.');
				}
				$catalog->setResolution($fields['trackSystem'] ?? false, $fields['resolveInterval'] ?? null);
				break;
			case 'rotate':
				if (array_keys($fields) !== ['publicKey'] || !is_string($fields['publicKey']) || $catalog->tunnel === null
					|| !hash_equals($catalog->tunnel['publicKey'], $fields['publicKey'])) {
					throw new InvalidField('publicKey', 'Confirm the current tunnel public key before rotating its identity.');
				}
				$topology->requireTunnel($catalog);
				$catalog->tunnel = array_replace($catalog->tunnel, $this->keys->createIdentity());
				break;
			default:
				throw new InvalidArgumentException('Unknown WireGuard configuration operation.');
		}
		try {
			$catalog->validate();
			if ($checkTopology) $topology->requireTunnel($catalog);
		} catch (InvalidField $error) {
			if ($operation === 'tunnel' && in_array($error->field, ['allowedIps','endpoint'], true)) {
				$field = $clear ? 'clearAdditional' : ($previous !== null && $previous['address'] === $values['address'] ? 'additionalAddress' : 'address');
				throw new InvalidField($field, 'A saved peer uses this tunnel prefix or overlaps the proposed address. Edit its endpoint or allowed hosts first.');
			}
			throw $error;
		}
		if ($commitKey !== null) {
			$commitKey();
		}
		if ($catalog->data() !== $before) {
			self::write($doc, $catalog);
		}
		return self::view($catalog, $topology, $doc);
	}

	private function peer(TunnelCatalog $catalog, #[\SensitiveParameter] array $fields): ?Closure {
		if ($catalog->tunnel === null) {
			throw new InvalidArgumentException('Save a WireGuard tunnel before adding peers.');
		}
		$id = $fields['id'] ?? null;
		if (array_key_exists('id', $fields) && (!is_string($id) || !isset($catalog->peers[$id]))) {
			throw new InvalidField('id', 'Select an existing peer or omit its ID to create one.');
		}
		$secret = $fields['presharedKey'] ?? null;
		$clear = $fields['clearPreshared'] ?? false;
		if ((array_key_exists('presharedKey', $fields) && (!is_string($secret) || !TextFormat::Key32->accepts($secret)))
			|| (array_key_exists('clearPreshared', $fields) && !is_bool($fields['clearPreshared'])) || ($clear && $secret !== null)) {
			throw new InvalidField('presharedKey', 'Supply one valid replacement key, clear the existing key, or leave it unchanged.');
		}
		unset($fields['id'], $fields['presharedKey'], $fields['clearPreshared']);
		$row = TunnelCatalog::peerFields($fields + ['enabled'=>$id === null || $catalog->peers[$id]['enabled']]);
		if ($id === null && count($catalog->peers) >= TunnelCatalog::MAX_PEERS) {
			throw new InvalidField('publicKey', 'This tunnel already has 32 peers.');
		}
		$id ??= bin2hex(random_bytes(16));
		$row['id'] = $id;
		$ref = $catalog->peers[$id]['pskRef'] ?? null;
		$commit = null;
		if ($secret !== null && ($ref === null || !hash_equals($this->keys->read($ref), $secret))) {
			$ref = bin2hex(random_bytes(16));
			$commit = fn() => $this->keys->install($ref, $secret);
		}
		if ($ref !== null && !$clear) {
			$row['pskRef'] = $ref;
		}
		$catalog->peers[$id] = $row;
		return $commit;
	}

	/** Native caller holds the configuration lock for all use of the verified paths. */
	public function withKeys(DOMDocument $doc, callable $use): mixed {
		$catalog = self::catalog($doc);
		$topology = TunnelTopology::fromDocument($doc);
		$topology->requireTunnel($catalog);
		$tunnel = $catalog->tunnel ?? throw new InvalidArgumentException('No WireGuard tunnel is configured.');
		$private = $this->keys->verifiedPath($tunnel['keyRef'], $tunnel['publicKey']);
		$paths = [];
		foreach (TunnelCatalog::enabledPeers($catalog->peers) as $peer) {
			if (isset($peer['pskRef'])) {
				$paths[$peer['id']] = $this->keys->verifiedPath($peer['pskRef']);
			}
		}
		return $use(self::view($catalog, $topology, $doc), $private, $paths);
	}

	/** Preserve all references still restorable from the System's own bounded configuration history. */
	private function retire(TunnelCatalog $currentCatalog): void {
		$refs = $currentCatalog->references();
		$current = $this->store->read();
		$history = ConfigurationHistory::read($this->store->directory . '/config-history.json');
		foreach (array_keys($history->descriptions($current)) as $id) {
			$doc = ConfigurationDocument::parse($history->select($current, $id));
			array_push($refs, ...self::catalog($doc)->references());
		}
		$this->keys->retire($refs);
	}

	public function backup(): void {
		$this->store->withLockedDocument(function (DOMDocument $doc): void {
			$catalog = self::catalog($doc);
			$tunnel = $catalog->tunnel ?? throw new RuntimeException('No WireGuard tunnel is configured.');
			$this->keys->verifiedPath($tunnel['keyRef'], $tunnel['publicKey']);
			$secrets = [];
			foreach ($catalog->references() as $ref) {
				$secrets[$ref] = $this->keys->read($ref);
			}
			$this->keys->backup(['format'=>1,'catalog'=>$catalog->data(),'keys'=>$secrets]);
		});
	}

	public function restore(string $expectedRevision): array {
		return $this->store->editDocument(function (DOMDocument $doc) use ($expectedRevision): array {
			$current = self::catalog($doc);
			$topology = TunnelTopology::fromDocument($doc);
			self::revision($expectedRevision, self::view($current, $topology, $doc));
			$backup = $this->keys->readBackup();
			if (count($backup) !== 3 || ($backup['format'] ?? null) !== 1 || !is_array($backup['catalog'] ?? null) || !is_array($backup['keys'] ?? null)) {
				throw new RuntimeException('Invalid protected WireGuard backup.');
			}
			$catalog = TunnelCatalog::decode($backup['catalog']);
			$topology->requireTunnel($catalog);
			$tunnel = $catalog->tunnel ?? throw new RuntimeException('The backup has no tunnel identity.');
			$needed = array_fill_keys($catalog->references(), true);
			if (array_diff_key($needed, $backup['keys']) || array_diff_key($backup['keys'], $needed)) {
				throw new RuntimeException('The protected backup has incomplete or additional keys.');
			}
			foreach ($backup['keys'] as $key) {
				if (!is_string($key) || !TextFormat::Key32->accepts($key)) {
					throw new RuntimeException('Invalid key material in the protected backup.');
				}
			}
			if (!hash_equals($tunnel['publicKey'], $this->keys->publicKey($backup['keys'][$tunnel['keyRef']]))) {
				throw new RuntimeException('The backup private key does not match the tunnel public identity.');
			}
			$this->retire($current);
			foreach ($backup['keys'] as $ref => $key) {
				$this->keys->install($ref, $key);
			}
			self::write($doc, $catalog);
			return self::view($catalog, $topology, $doc);
		});
	}
}
