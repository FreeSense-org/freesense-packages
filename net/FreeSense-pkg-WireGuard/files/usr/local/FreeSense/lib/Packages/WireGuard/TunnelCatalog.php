<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** One fixed native tunnel and its ordered, independently identified peers. */
final class TunnelCatalog {
	public const string DEVICE = 'tun_wg0';
	public const int MAX_PEERS = 32;
	public const int DEFAULT_INTERVAL = 300;
	private const array INTERVAL = ['type'=>'integer','min'=>0,'max'=>86400];
	private const array ID = ['type'=>'string','format'=>'identifier128','maxBytes'=>32];
	private const array KEY = ['type'=>'string','format'=>'key32','maxBytes'=>44];
	private const array TEXT = ['type'=>'string','format'=>'printableLine','maxBytes'=>64];
	private const array PORT = ['type'=>'integer','min'=>1,'max'=>65535];
	private const array TUNNEL = ['enabled'=>['type'=>'boolean'], 'description'=>self::TEXT,
		'role'=>['type'=>'string','format'=>'internalRole','maxBytes'=>32], 'listenPort'=>self::PORT,
		'address'=>['type'=>'string','format'=>'connectedHost','maxBytes'=>43]];
	private const array PEER = ['description'=>self::TEXT,'publicKey'=>self::KEY,
		'endpoint'=>['type'=>'string','format'=>'routedEndpoint','maxBytes'=>254],'endpointPort'=>self::PORT,
		'allowedIps'=>['type'=>'list','minItems'=>1,'maxItems'=>16,'unique'=>true,
			'items'=>['type'=>'string','format'=>'routedPeerPrefix','maxBytes'=>43]],
		'keepalive'=>['type'=>'integer','min'=>0,'max'=>65535], 'enabled'=>['type'=>'boolean']];

	private function __construct(public ?array $tunnel, public array $peers) {}

	public static function empty(): self {
		return new self(null, []);
	}

	public static function decode(array $data): self {
		if (array_diff_key($data, ['tunnel'=>true,'peers'=>true]) || !array_key_exists('tunnel', $data)
			|| !is_array($data['peers'] ?? null) || !array_is_list($data['peers']) || count($data['peers']) > self::MAX_PEERS) {
			throw new InvalidArgumentException('Invalid saved WireGuard catalog.');
		}
		$tunnel = $data['tunnel'];
		if ($tunnel !== null) {
			if (!is_array($tunnel)) {
				throw new InvalidArgumentException('Invalid saved WireGuard tunnel.');
			}
			$tunnel = self::fields($tunnel, self::tunnelSchema($tunnel) + ['id'=>self::ID,'keyRef'=>self::ID,'publicKey'=>self::KEY]);
			self::validTunnel($tunnel);
		}
		$peers = [];
		foreach ($data['peers'] as $peer) {
			if (!is_array($peer)) {
				throw new InvalidArgumentException('Invalid saved WireGuard peer.');
			}
			$schema = self::peerSchema($peer) + ['id'=>self::ID];
			if (array_key_exists('pskRef', $peer)) {
				$schema['pskRef'] = self::ID;
			}
			$record = self::canonicalPeer(self::fields($peer + ['enabled'=>true], $schema));
			if (isset($peers[$record['id']]) || $record['id'] === ($tunnel['id'] ?? null)) {
				throw new InvalidArgumentException('Duplicate WireGuard record identifier.');
			}
			$peers[$record['id']] = $record;
		}
		$catalog = new self($tunnel, $peers);
		$catalog->validate();
		return $catalog;
	}

	private static function fields(#[\SensitiveParameter] array $input, array $schema): array {
		if (array_diff_key($input, $schema)) {
			throw new InvalidArgumentException('Unexpected WireGuard field.');
		}
		$result = [];
		foreach ($schema as $name => $spec) {
			try {
				$result[$name] = ScalarInput::normalize($input[$name] ?? null, $spec, false);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name, $error->getMessage());
			}
		}
		return $result;
	}

	private static function tunnelSchema(array $input): array {
		$schema = self::TUNNEL;
		if (array_key_exists('additionalAddress', $input)) $schema['additionalAddress'] = self::TUNNEL['address'];
		if (array_key_exists('resolveInterval', $input)) $schema['resolveInterval'] = self::INTERVAL;
		if (array_key_exists('trackSystem', $input)) $schema['trackSystem'] = ['type'=>'boolean'];
		return $schema;
	}

	public function setResolution(bool $track, mixed $interval): void {
		if ($track && $interval !== null) throw new InvalidField('resolveInterval','Use the System interval or enter a package interval.');
		$this->setInterval($track ? ($this->tunnel['resolveInterval'] ?? self::DEFAULT_INTERVAL) : $interval);
		$identity = array_intersect_key($this->tunnel, array_flip(['id','keyRef','publicKey']));
		$this->tunnel = array_diff_key($this->tunnel, $identity, ['trackSystem'=>true]) + ($track ? ['trackSystem'=>true] : []) + $identity;
	}

	public function setInterval(mixed $interval): void {
		if ($this->tunnel === null || !is_int($interval)) throw new InvalidField('resolveInterval','Choose an interval for a configured tunnel.');
		$value = self::fields(['resolveInterval'=>$interval], ['resolveInterval'=>self::INTERVAL]);
		$identity = array_intersect_key($this->tunnel, array_flip(['id','keyRef','publicKey']));
		$tunnel = array_diff_key($this->tunnel, $identity, ['resolveInterval'=>true]);
		$this->tunnel = $tunnel + ($interval === self::DEFAULT_INTERVAL ? [] : $value) + $identity;
	}

	public static function tunnelFields(array $input): array {
		$tunnel = self::fields($input, self::tunnelSchema($input));
		self::validTunnel($tunnel);
		return $tunnel;
	}

	private static function validTunnel(array &$tunnel): void {
		if (($tunnel['trackSystem'] ?? null) === false) unset($tunnel['trackSystem']);
		if (($tunnel['resolveInterval'] ?? null) === self::DEFAULT_INTERVAL) unset($tunnel['resolveInterval']);
		TunnelAddresses::prefixes($tunnel);
		foreach (['address','additionalAddress'] as $field) {
			if (isset($tunnel[$field])) $tunnel[$field] = TunnelAddresses::canonical($tunnel[$field]);
		}
		if ($tunnel['role'] === 'lan' || !InterfaceBinding::validInternalRole($tunnel['role'])) {
			throw new InvalidField('role', 'Choose an assigned OPT interface for the tunnel.');
		}
	}

	private static function peerSchema(array $input): array {
		$schema = self::PEER;
		if (array_key_exists('dynamic', $input)) {
			$schema['dynamic'] = ['type'=>'boolean'];
			if ($input['dynamic'] === true) {
				foreach (['endpoint','endpointPort'] as $field) {
					if (array_key_exists($field, $input)) throw new InvalidField($field, 'Omit the fixed endpoint while Dynamic Endpoint is enabled.');
					unset($schema[$field]);
				}
			}
		}
		return $schema;
	}

	public static function peerFields(array $input): array {
		return self::canonicalPeer(self::fields($input + ['enabled'=>true], self::peerSchema($input)));
	}

	private static function canonicalPeer(array $row): array {
		if (isset($row['endpoint'])) {
			$row['endpoint'] = self::isNamed($row) ? strtolower(rtrim($row['endpoint'], '.')) : TunnelAddresses::canonical($row['endpoint']);
			unset($row['dynamic']); // Preserve the shape and revision of fixed peers.
		}
		$row['allowedIps'] = array_map(TunnelAddresses::canonical(...), $row['allowedIps']);
		return $row;
	}

	public static function isNamed(array $peer): bool {
		return isset($peer['endpoint']) && \FreeSense\Network\IpLiteral::parse($peer['endpoint']) === null;
	}

	public function validate(): void {
		if ($this->peers === []) {
			return;
		}
		if ($this->tunnel === null || count($this->peers) > self::MAX_PEERS) {
			throw new InvalidField('publicKey', 'Configure one tunnel and at most 32 peers.');
		}
		$prefixes = TunnelAddresses::prefixes($this->tunnel);
		$owned = array_fill_keys(array_map(static fn(string $cidr): string => explode('/', $cidr, 2)[0], $prefixes), true);
		$keys = [$this->tunnel['publicKey']=>true];
		$refs = [$this->tunnel['keyRef']=>true];
		foreach ($this->peers as $peer) {
			$key = $peer['publicKey'];
			if (isset($keys[$key])) {
				throw new InvalidField('publicKey', 'Each tunnel and peer must have its own public identity.');
			}
			$keys[$key] = true;
			if (isset($peer['pskRef'])) {
				if (isset($refs[$peer['pskRef']])) {
					throw new InvalidArgumentException('Repeated WireGuard secret reference.');
				}
				$refs[$peer['pskRef']] = true;
			}
			TunnelAddresses::requirePeer($prefixes, $peer, $owned);
		}
		TunnelAddresses::requireSites($this->peers, $prefixes);
	}

	public function usesIpv6(bool $enabledOnly = false): bool {
		return ($this->tunnel !== null && isset(TunnelAddresses::prefixes($this->tunnel)[6]))
			|| array_any($this->peers, static fn(array $peer): bool => (!$enabledOnly || $peer['enabled']) && str_contains($peer['endpoint'] ?? '', ':'));
	}

	public function data(): array {
		// The original on-disk form represented an enabled peer without a flag.
		$stored = [];
		foreach ($this->peers as $peer) {
			if ($peer['enabled']) {
				unset($peer['enabled']);
			}
			$stored[] = $peer;
		}
		return ['tunnel'=>$this->tunnel, 'peers'=>$stored];
	}

	public static function enabledPeers(array $peers): array {
		return array_values(array_filter($peers, static fn(array $peer): bool => $peer['enabled']));
	}

	public function publicData(): array {
		$tunnel = $this->tunnel;
		if ($tunnel !== null) {
			unset($tunnel['keyRef']);
			$tunnel['device'] = self::DEVICE;
		}
		$public = [];
		foreach ($this->peers as $peer) {
			$peer['hasPresharedKey'] = isset($peer['pskRef']);
			unset($peer['pskRef']);
			$public[] = $peer;
		}
		return ['tunnel'=>$tunnel, 'peers'=>$public];
	}

	public function references(): array {
		return $this->tunnel === null ? [] : [$this->tunnel['keyRef'], ...array_column($this->peers, 'pskRef')];
	}
}
