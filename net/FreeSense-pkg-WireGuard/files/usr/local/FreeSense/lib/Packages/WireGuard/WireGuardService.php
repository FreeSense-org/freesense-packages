<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WireGuard;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

/** The kernel carries the tunnel. Configuration and native PF authorization stay under the caller's config lock. */
final readonly class WireGuardService {
	private WireGuardDevice $device;
	private Settings $settings;
	private string $receipt;
	private string $resolution;
	private StaticRouteService $routes;

	public function __construct(private ConfigurationStore $store, private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-wireguard'),
		private SnapshotCollector $interfaces = new SnapshotCollector()) {
		$this->device = new WireGuardDevice($state);
		$this->settings = new Settings($store);
		$this->routes = new StaticRouteService($store);
		$this->receipt = $state->directory . '/active.json';
		$this->resolution = $state->directory . '/resolution.json';
	}

	public function prepare(DOMDocument $doc): void {
		$this->state->exclusive(function () use ($doc): void {
			$snapshot = $this->settings->snapshot($doc);
			if ($snapshot['tunnel']['enabled'] ?? false) {
				$this->device->prepare();
			} else {
				$this->withdraw();
			}
		});
	}

	public function applyConfirmed(DOMDocument $doc, string $expected, SavedCandidate $active, bool $timer = false): array {
		return $this->state->exclusive(function () use ($doc, $expected, $active, $timer): array {
			$data = $this->settings->snapshot($doc);
			if ($expected !== $data['revision']) {
				throw new DomainException('The WireGuard configuration changed. Refresh before applying.');
			}
			$previousDns = WireGuardDevice::record($this->resolution, 65536);
			if ($timer) {
				if ($previousDns !== null && $previousDns['revision'] !== $data['revision']) {
					$this->withholdNames($previousDns, 'Draft changed; apply required', false);
					return ['refreshed'=>false];
				}
				if (isset($previousDns['trackSystem'])) $previousDns['interval'] = $data['effectiveResolveInterval'];
				if (!EndpointResolution::due($previousDns, $data['revision'], time())) return ['refreshed'=>false];
				if (($this->device->owner()['marker'] ?? null) !== $previousDns['marker']) {
					$this->disarm();
					throw new DomainException('Apply WireGuard again after the reserved interface changes.');
				}
			}
			$sites = [];
			try {
				$tunnel = $data['tunnel'];
				$peers = TunnelCatalog::enabledPeers($data['peers']);
				if (!($tunnel['enabled'] ?? false) || $peers === []) {
					$this->withdraw();
					if ($tunnel['enabled'] ?? false) {
						$this->device->prepare();
					}
					return WireGuardStatus::stopped();
				}
				$sites = TunnelAddresses::sites($peers);
				$this->routes->requireSiteRoutes($doc, $tunnel['role'], WireGuardDevice::NAME, $sites);
				$this->device->prepare();
				$devices = $this->interfaces->collect()->devices;
				$permits = new TunnelPermits($active);
				$wan = InterfaceBinding::forRole($doc, 'wan')->device;
				$prefixes = TunnelAddresses::prefixes($tunnel);
				$dns = null;
				$nameKeys = [];
				if (EndpointResolution::names($peers)) {
					$marker = $this->device->owner()['marker'];
					$dns = EndpointResolution::resolve($doc,$tunnel,$peers,$permits,$devices,$wan,$prefixes,$sites,
						($previousDns['marker'] ?? null) === $marker ? $previousDns['observations'] : []);
					$nameKeys = array_flip(array_column($dns->observations, 'publicKey'));
					$peers = $dns->peers;
				}
				if (!$peers) {
					if ($timer && array_diff(WireGuardStatus::peers(), array_keys($nameKeys))) {
						$this->withholdNames($previousDns, 'Native peers changed; apply required', false);
						return ['refreshed'=>false];
					}
					$this->device->withdrawPeers();
					$this->recordResolution($data, $dns);
					return WireGuardStatus::stopped() + ['resolution'=>EndpointResolution::publicRows($dns->observations)];
				}
				if ($timer) $peers = array_values(array_filter($peers, static fn(array $peer): bool => isset($nameKeys[$peer['publicKey']])));
				$roaming = $permits->require($doc, $tunnel, $peers, $devices);
				TunnelPaths::require($doc, $prefixes, $peers, $wan, $devices, $roaming);
				$result = $this->settings->withKeys($doc, function (array $snapshot, string $privatePath, array $psks) use ($doc, $tunnel, $prefixes,
					$peers, $devices, $sites, $wan, $roaming, $timer, $nameKeys, $previousDns): array {
					$owner = $this->device->owner();
					$current = $devices[WireGuardDevice::NAME];
					$previous = WireGuardDevice::record($this->receipt, 8192);
					$observed = WireGuardStatus::read(in_array('UP', $current['flags'], true));
					$steady = ($previous['marker'] ?? null) === $owner['marker'] && $this->matchesTunnel($observed, $tunnel, $prefixes, $current);
					$installed = $observed['running'] ? array_column($observed['peers'], null, 'publicKey')
						: array_fill_keys(WireGuardStatus::peers(), null);
					if ($timer) {
						// A timer can resume only a tunnel parked by this same hostname generation.
						if (!$steady && (!($previousDns['waiting'] ?? false) || !$this->device->parked($owner) || $installed !== [])) {
							throw new DomainException('Confirm the WireGuard tunnel before refreshing its hostname peers.');
						}
						$installed = array_intersect_key($installed, $nameKeys);
					}
					$stale = TunnelPaths::staleLearned($peers, $observed['peers'], $roaming, $wan);
					$plan = WireGuardPeerPlan::forPeers($installed, $peers, $psks, $steady ? ($previous['peerKeyVersions'] ?? []) : [], $stale);
					$versions = $plan->keyVersions;
					if ($timer) $versions += array_diff_key($previous['peerKeyVersions'] ?? [], $nameKeys);
					$receipt = ['marker'=>$owner['marker'], 'revision'=>$snapshot['revision'], 'peerKeyVersions'=>$versions];
					if ($steady) $this->routes->requireSiteRoutes($doc, $tunnel['role'], WireGuardDevice::NAME, $sites, true);
					if (!$stale && $steady && $previous['revision'] === $snapshot['revision'] && $this->matchesPeers($observed, $peers, $timer ? $nameKeys : null)) {
						if (!isset($previous['peerKeyVersions'])) {
							// An accepted generation from before peer-level receipts already bound these exact secrets.
							PrivateFile::replace($this->receipt, json_encode($receipt, JSON_THROW_ON_ERROR));
						}
						return $observed;
					}
					$this->device->resume();
					$set = ['/usr/bin/wg','set',WireGuardDevice::NAME];
					$readdress = !TunnelAddresses::ready($current, $prefixes);
					if ($readdress) {
						WireGuardDevice::command(['/sbin/ifconfig', WireGuardDevice::NAME, 'down']);
						foreach (['inet','inet6'] as $af) {
							foreach ($current[$af] as $address) {
								if ($af === 'inet6' && $address['scope'] === 'link') continue;
								WireGuardDevice::command(['/sbin/ifconfig', WireGuardDevice::NAME, $af, $address['address'], '-alias']);
							}
						}
					}
					if (!$steady) array_push($set, 'private-key', $privatePath, 'listen-port', (string)$tunnel['listenPort']);
					if ($readdress) {
						if (isset($prefixes[6])) {
							WireGuardDevice::command(['/sbin/ifconfig', WireGuardDevice::NAME, 'inet6', '-ifdisabled']);
							WireGuardDevice::command(['/sbin/ifconfig', WireGuardDevice::NAME, 'inet6', $prefixes[6], 'alias']);
						}
						$args = ['/sbin/ifconfig', WireGuardDevice::NAME];
						if (isset($prefixes[4])) array_push($args, 'inet', $prefixes[4]);
						WireGuardDevice::command([...$args, 'up']);
					} elseif (!in_array('UP', $current['flags'], true)) {
						WireGuardDevice::command(['/sbin/ifconfig', WireGuardDevice::NAME, 'up']);
					}
					$now = $this->interfaces->collect(WireGuardDevice::NAME)->devices[WireGuardDevice::NAME] ?? [];
					for ($i = 0; isset($prefixes[6]) && !$steady && $i < 40 && !TunnelAddresses::ready($now, $prefixes); $i++) {
						usleep(100000);
						$now = $this->interfaces->collect(WireGuardDevice::NAME)->devices[WireGuardDevice::NAME] ?? [];
					}
					if (!$steady) $this->routes->requireSiteRoutes($doc, $tunnel['role'], WireGuardDevice::NAME, $sites, true);
					if (!$steady || $plan->arguments !== []) {
						WireGuardDevice::command([...$set, ...$plan->arguments]);
					}
					$result = WireGuardStatus::read(in_array('UP', $now['flags'] ?? [], true));
					if (!$this->matchesTunnel($result, $tunnel, $prefixes, $now) || !$this->matchesPeers($result, $peers, $timer ? $nameKeys : null)) {
						throw new RuntimeException('Could not confirm native WireGuard configuration.');
					}
					if (TunnelPaths::staleLearned($peers, $result['peers'], $roaming, $wan)) {
						throw new \DomainException('A learned source is outside the confirmed roaming listener policy.');
					}
					foreach ($peers as $peer) {
						foreach ($peer['allowedIps'] as $allowed) {
							TunnelPaths::requireRoute(explode('/', $allowed)[0], WireGuardDevice::NAME);
						}
					}
					PrivateFile::replace($this->receipt, json_encode($receipt, JSON_THROW_ON_ERROR));
					return $result;
				});
				$this->recordResolution($data, $dns);
				return $result;
			} catch (Throwable $error) {
				if ($timer) $this->withholdNames($previousDns, 'Tunnel authorization unavailable');
				elseif ($sites) $this->device->withdrawPeers();
				else $this->withdraw();
				throw $error;
			}
		});
	}

	private function recordResolution(array $data, ?EndpointResolution $dns): void {
		if ($dns === null) {
			$this->disarm();
			return;
		}
		$record = ['marker'=>$this->device->owner()['marker'], 'revision'=>$data['revision'],
			'waiting'=>$dns->peers === [], 'interval'=>$data['effectiveResolveInterval'], 'checkedAt'=>time(), 'observations'=>$dns->observations];
		if ($data['tunnel']['trackSystem'] ?? false) $record['trackSystem'] = true;
		PrivateFile::replace($this->resolution, json_encode($record, JSON_THROW_ON_ERROR));
	}

	private function disarm(): void {
		if (WireGuardDevice::record($this->resolution, 65536) !== null && !unlink($this->resolution)) {
			throw new RuntimeException('Could not disarm hostname refresh.');
		}
	}

	public function refresh(?int &$next = null): array {
		$record = WireGuardDevice::record($this->resolution, 65536);
		if ($record === null) return ['refreshed'=>false];
		$clock = $record;
		if (isset($record['trackSystem'])) $clock['interval'] = $this->store->withLockedDocument(static fn(DOMDocument $doc): int =>
			\FreeSense\Firewall\Aliases\AliasResolutionInterval::snapshot($doc)['seconds']);
		if ($clock['interval'] > 0) $next = min(time(), $clock['checkedAt']) + $clock['interval'];
		if (!EndpointResolution::due($clock, $record['revision'], time())) return ['refreshed'=>false];
		$next = time() + $clock['interval'];
		$entered = false;
		try {
			return PolicyActivation::forStore($this->store)->withActive(function (DOMDocument $doc, SavedCandidate $active) use (&$entered): array {
				$entered = true;
				$revision = $this->settings->snapshot($doc)['revision'];
				return $this->applyConfirmed($doc, $revision, $active, true);
			});
		} catch (\DomainException | RuntimeException $failure) {
			// An unrecognized System policy cannot authorize a retained DNS peer. Never touch other peers here.
			if (!$entered) $this->state->exclusive(function () use ($record): void {
				$now = WireGuardDevice::record($this->resolution, 65536);
				if ($now !== $record) return;
				$this->withholdNames($record, 'Firewall approval unavailable');
			});
			throw $failure;
		}
	}

	private function withholdNames(array $record, string $reason, bool $retry = true): void {
		if (($this->device->owner()['marker'] ?? null) !== $record['marker']) return;
		$installed = array_flip(WireGuardStatus::peers());
		$args = [];
		foreach ($record['observations'] as &$row) {
			if (isset($installed[$row['publicKey']])) array_push($args, 'peer', $row['publicKey'], 'remove');
			$row['address'] = null;
			$row['state'] = $reason;
			$row['checkedAt'] = time();
		}
		unset($row);
		if ($args) WireGuardDevice::command(['/usr/bin/wg','set',WireGuardDevice::NAME,...$args]);
		$record['checkedAt'] = time();
		if (!$retry) { $record['interval'] = 0; unset($record['trackSystem']); }
		PrivateFile::replace($this->resolution, json_encode($record, JSON_THROW_ON_ERROR));
	}

	private function matchesTunnel(array $observed, array $tunnel, array $prefixes, array $interface): bool {
		return $observed['running'] && $observed['publicKey'] === $tunnel['publicKey'] && $observed['listenPort'] === $tunnel['listenPort']
			&& TunnelAddresses::ready($interface, $prefixes);
	}

	private function matchesPeers(array $observed, array $peers, ?array $scope = null): bool {
		if ($scope !== null) $observed['peers'] = array_filter($observed['peers'], static fn(array $peer): bool => isset($scope[$peer['publicKey']]));
		if (count($observed['peers']) !== count($peers)) {
			return false;
		}
		$native = array_column($observed['peers'], null, 'publicKey');
		foreach ($peers as $peer) {
			if (!WireGuardPeerPlan::matches($native[$peer['publicKey']] ?? null, $peer)) {
				return false;
			}
		}
		return true;
	}

	public function status(): array {
		return $this->state->exclusive(function (): array {
			if ($this->device->owner() === null) {
				return WireGuardStatus::stopped();
			}
			$link = $this->interfaces->collect(WireGuardDevice::NAME)->devices[WireGuardDevice::NAME] ?? null;
			if ($link === null) {
				throw new RuntimeException('Could not observe the reserved WireGuard interface.');
			}
			$status = WireGuardStatus::read(in_array('UP', $link['flags'], true));
			$record = WireGuardDevice::record($this->resolution, 65536);
			if ($record !== null) $status['resolution'] = EndpointResolution::publicRows($record['observations']);
			return $status;
		});
	}

	private function withdraw(): void {
		$this->disarm();
		try {
			$retained = $this->routes->retainsDevice(WireGuardDevice::NAME);
		} catch (Throwable $failure) {
			$this->device->withdrawPeers();
			throw $failure;
		}
		if ($retained) $this->device->withdrawPeers();
		else $this->device->stop();
	}

	public function stop(): void {
		$entered = false;
		try {
			$this->store->withLockedDocument(function () use (&$entered): void {
				$entered = true;
				$this->state->exclusive($this->withdraw(...));
			});
		} catch (Throwable $failure) {
			// Even an unreadable configuration must allow isolation of a provably owned interface.
			if (!$entered) $this->state->exclusive(function (): void { $this->disarm(); $this->device->withdrawPeers(); });
			throw $failure;
		}
	}
}
