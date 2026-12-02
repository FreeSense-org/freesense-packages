<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use DomainException;
use FreeSense\Fleet\PinnedConnection;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Validation\InvalidField;

/** Transport settings are keyed to the node's enrolled callback identity. A successful save reports configuration only. */
final readonly class ConnectionPage implements PackageQueryPage {
	private string $configDir;
	private ControllerVault $vault;

	public function __construct(?string $configDir = null) {
		$this->configDir = $configDir ?? (getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->vault = new ControllerVault($this->configDir);
	}

	private function row(array $db, array $node): array {
		$authority = ControllerKeys::callbackAuthority($db['identity']['prefix'], $node['host']);
		$route = PinnedConnection::configured($this->configDir, $authority, $node['fingerprint']);
		return [
			'node' => $node['node'], 'label' => $node['label'], 'hostname' => $node['hostname'], 'authority' => $authority,
			...$route,
			'lastPath' => $node['lastPath'] ?? null, 'lastFallback' => $node['observation']['fallback'] ?? false, 'lastSeen' => $node['lastSeen'] ?? null,
			'revision' => hash('sha256', json_encode([$node['node'], $authority, $node['fingerprint'], $route], JSON_THROW_ON_ERROR)),
		];
	}

	public function values(): array {
		return $this->vault->inspect(function (array $db): array {
			$nodes = [];
			foreach ($db['nodes'] as $node) $nodes[] = $this->row($db, $node);
			return ['nodes' => $nodes];
		});
	}

	public function queryValues(array $query): array {
		$view = $this->values();
		if (($query['show'] ?? 'all') === 'fallback') $view['nodes'] = array_values(array_filter($view['nodes'],static fn(array $row): bool => $row['lastFallback']));
		$q = $query['q'] ?? '';
		if ($q !== '') $view['nodes'] = array_values(array_filter($view['nodes'], static fn(array $row): bool =>
			stripos(implode(' ', [$row['label'], $row['hostname'], $row['authority'], $row['method']]), $q) !== false));
		return $view;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation !== 'save') throw new \InvalidArgumentException('Unknown Fleet connection operation.');
		$fallback = $fields['fallback'] ?? 'none';
		if ($fields['method'] === 'wireguard' && $fallback !== 'none') throw new InvalidField('fallback','Choose a different primary method to use WireGuard as the fallback.');
		try {
			$route = PinnedConnection::route($fields['method'],$fields['address'] ?? null,$fields['port'] ?? null,$fallback);
		} catch (\InvalidArgumentException|\TypeError) {
			throw new InvalidField(in_array($fields['method'],['direct','tailscale'],true) ? 'address' : 'port','Choose the destination address or loopback port for this method.');
		}
		// Hold enrollment stable until the profile update has committed under its own compare-and-set lock.
		return $this->vault->transaction(function (array &$db) use ($fields, $route): array {
			$node = $db['nodes'][$fields['node']] ?? throw new InvalidField('node', 'Choose an enrolled firewall.');
			$current = $this->row($db, $node);
			if (!hash_equals($current['revision'], $fields['revision'])) throw new DomainException('The connection setting changed. Refresh first.');
			PinnedConnection::save($this->configDir,$current['authority'],$node['fingerprint'],$route,array_intersect_key($current,$route));
			ActivityLog::record($db,'Connection saved',$node['label'],node:$fields['node']);
			return ['saved' => true];
		});
	}
}
