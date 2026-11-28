<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Avahi;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\MdnsConfiguration;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;
use Throwable;

final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function snapshot(DOMDocument $doc, AvahiPolicy $policy): array {
		$roles = InterfaceBinding::internalAssignments($doc);
		$revision = hash('sha256', json_encode([$policy->fields, $policy->bindings, $roles, MdnsConfiguration::bridgeEnabled($doc)], JSON_THROW_ON_ERROR));
		return $policy->fields + ['revision' => $revision, 'availableRoles' => array_keys($roles), 'roleDevices' => $roles, 'approvedDevices' => $policy->bindings];
	}

	public function values(): array {
		$doc = $this->store->document();
		return self::snapshot($doc, AvahiPolicy::fromDocument($doc));
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$revision = $fields['revision'] ?? null;
		unset($fields['revision']);
		if (!is_string($revision)) {
			throw new InvalidArgumentException('Refresh the Avahi settings before continuing.');
		}
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			return self::apply($doc, new AvahiService(), $revision);
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown Avahi operation.');
		}
		$before = self::snapshot($doc, AvahiPolicy::fromDocument($doc));
		if ($before['revision'] !== $revision) {
			throw new DomainException('The Avahi settings or interface assignments changed. Refresh and review.');
		}
		$policy = AvahiPolicy::draft($fields, $doc);
		$after = self::snapshot($doc, $policy);
		if ($revision !== $after['revision']) {
			$policy->write($doc);
		}
		return $after;
	}

	public function reconcile(AvahiService $service): void {
		$this->store->withLockedDocument(fn(DOMDocument $doc): array => self::apply($doc, $service, null));
	}

	private static function apply(DOMDocument $doc, AvahiService $service, ?string $revision): array {
		try {
			$policy = AvahiPolicy::fromDocument($doc);
			$snapshot = self::snapshot($doc, $policy);
		} catch (Throwable $error) {
			$service->stop();
			throw $error;
		}
		if ($revision !== null && $revision !== $snapshot['revision']) {
			throw new DomainException('The Avahi settings changed before applying.');
		}
		$service->apply($doc, $policy);
		return $snapshot;
	}
}
