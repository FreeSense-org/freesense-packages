<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Suricata;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;

/** Shared by every Suricata page: read the saved configuration, change it under its revision and apply it to the affected instances. */
final readonly class Store {
	public ConfigurationStore $store;
	public Service $service;

	public function __construct(?ConfigurationStore $store = null, ?Service $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->service = $service ?? new Service();
	}

	public function config(DOMDocument $doc): Config {
		return Config::fromDocument($doc);
	}

	public function current(): Config {
		return $this->config($this->store->document());
	}

	/**
	 * Replace some sections when the page's revision is still the saved one. The instances named in `$apply` (uuids, or null for none) are
	 * brought up to date before the configuration is written, so a configuration the engine rejects is not saved.
	 * @param callable(Config):array $change the sections to replace
	 * @param list<string>|(Closure(Config,Config):list<string>)|null $apply interface instances to apply (or a function choosing them from the old and the new configuration), null for none
	 */
	public function commit(DOMDocument $doc, string $revision, callable $change, array|Closure|null $apply = null, bool $reload = false): Config {
		$before = $this->config($doc);
		if (!hash_equals($before->revision(), $revision)) {
			throw new DomainException('The Suricata configuration changed. Refresh before saving.');
		}
		$after = $before->with($change($before), Service::roles($doc));
		if ($after->data !== $before->data || !$before->configured) {
			$uuids = $apply instanceof Closure ? $apply($before, $after) : $apply;
			if ($uuids !== null && $uuids !== []) $this->service->apply($after, $doc, $reload, $uuids);
			$after->write($doc);
		}
		return $after;
	}

	/** The instances that use a list: pass list (home, external, pass), suppress list or SID list. @return list<string> */
	public static function using(Config $c, string $section, string $name): array {
		$keys = match ($section) {
			'passlist' => ['homelistname', 'externallistname', 'passlistname'],
			'suppress' => ['suppresslistname'],
			default => Config::SID_FILES,
		};
		$uuids = [];
		foreach ($c->interfaces() as $row) {
			if (array_any($keys, static fn(string $k): bool => $row[$k] === $name)) $uuids[] = $row['uuid'];
		}
		return $uuids;
	}
}
