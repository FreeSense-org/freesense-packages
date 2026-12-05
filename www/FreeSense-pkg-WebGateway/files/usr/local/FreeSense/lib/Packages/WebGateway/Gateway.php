<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\RawGate;
use FreeSense\System\CommandOutput;

/** Shared by every Web Gateway page: read the saved settings and what they refer to, change them under a revision, and apply them. */
final readonly class Gateway {
	public const string ANTIVIRUS = '/usr/local/sbin/freesense-webgateway-av';
	public ConfigurationStore $store;
	public Service $service;
	private Closure $companion;
	public RawGate $gate;

	/** @param ?Closure():bool $companion whether the Local Antivirus companion is installed */
	public function __construct(?ConfigurationStore $store = null, ?Service $service = null, ?Closure $companion = null, ?RawGate $gate = null) {
		$this->gate = $gate ?? Raw::gate();
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->companion = $companion ?? static fn(): bool => is_executable(self::ANTIVIRUS);
		$this->service = $service ?? new Service(antivirus: static function (array $settings, bool $enable): void {
			if (is_executable(self::ANTIVIRUS)) {
				CommandOutput::read([self::ANTIVIRUS, $enable ? 'start' : 'stop'], 4096, ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin']);
			}
		}, gate: $this->gate);
	}

	public function installedAntivirus(): bool {
		return ($this->companion)();
	}

	/** @return array{0:array<string,mixed>,1:Context} */
	public function load(DOMDocument $doc): array {
		return [Store::read($doc), Context::fromDocument($doc, $this->installedAntivirus())];
	}

	public static function revision(array $settings, Context $context): string {
		return hash('sha256', json_encode([$settings, $context->digest()], JSON_THROW_ON_ERROR));
	}

	/**
	 * What every page shows: the stored values of its own fields (the parent proxy password only as set or not), the revision,
	 * the service state and the choices the settings refer to.
	 * @return array<string,mixed>
	 */
	public function values(string $page, ?DOMDocument $doc = null, ?ApiIdentity $identity = null): array {
		[$settings, $context] = $this->load($doc ?? $this->store->document());
		$own = [];
		foreach (Spec::pageFields($page) as $name => $field) {
			$own[$name] = match ($field['type']) {
				'b' => $settings[$name] === 'on',
				'n' => (int)$settings[$name],
				's' => null,
				default => $settings[$name],
			};
		}
		unset($own['upstream_password']);
		$status = $this->service->status($settings);
		if (Raw::onPage($page)) {
			$items = Raw::items($settings);
			$own['advanced'] = $this->gate->status($items, $identity, Raw::FIELDS);
			$own['issues'] = $items !== [] && !$own['advanced']['confirmed'] ? [Raw::NOTICE] : [];
		}
		return $own + ['page' => $page, 'revision' => self::revision($settings, $context), 'status' => $status, 'enabled' => $settings['enable'] === 'on',
			'roleLabels' => array_map(static fn(array $role): string => $role['label'], $context->roles), 'authorities' => $context->authorities(),
			'servers' => $context->serverTypes(), 'antivirusInstalled' => $this->installedAntivirus(), 'upstream_password_set' => $settings['upstream_password'] !== ''];
	}

	/** Check the revision, validate the whole configuration, install it into the running proxy, then write it. @return array<string,mixed> */
	public function commit(DOMDocument $doc, string $page, array $fields, ?ApiIdentity $identity = null): array {
		$revision = $fields['revision'] ?? '';
		unset($fields['revision']);
		[$before, $context] = $this->load($doc);
		if (!hash_equals(self::revision($before, $context), (string)$revision)) {
			throw new DomainException('The Web Gateway configuration changed. Refresh before saving.');
		}
		$held = $this->gate->held($identity);
		$beforeItems = Raw::items($before);
		$wasTrusted = $this->gate->trusted($beforeItems);
		if (!$held) {
			// The raw fields keep their stored value whatever was submitted.
			$fields = array_diff_key($fields, array_flip(Raw::FIELDS));
		}
		$after = Editor::apply($before, $page, $fields, $context);
		if (!$held) {
			$after = RawGate::carry($after, $before, Raw::FIELDS);
		}
		$afterItems = Raw::items($after);
		if ($after !== $before || !self::stored($doc)) {
			$sameItems = $beforeItems === $afterItems;
			$confirmed = $this->gate->trusted($afterItems) || ($wasTrusted && ($sameItems || $held || RawGate::onlyRemoved($beforeItems, $afterItems)));
			$this->service->apply($after, $context, $confirmed);
			Store::write($doc, $after);
			$this->gate->keep($beforeItems, $afterItems, $wasTrusted, $identity);
		}
		return ['saved' => true];
	}

	/** A holder of the advanced grant confirms the raw content exactly as it is stored, and the proxy starts using it. @return array<string,mixed> */
	public function confirmAdvanced(DOMDocument $doc, array $fields, ?ApiIdentity $identity): array {
		$by = $this->gate->requireHolder($identity, 'Confirming the expert directives needs the Web Gateway advanced privilege.');
		[$settings, $context] = $this->load($doc);
		if (!hash_equals(self::revision($settings, $context), (string)($fields['revision'] ?? ''))) {
			throw new DomainException('The Web Gateway configuration changed. Refresh before saving.');
		}
		$items = Raw::items($settings);
		if ($items !== [] && !$this->gate->trusted($items)) {
			$this->service->apply($settings, $context, true);
			$this->gate->confirm($items, $by);
		}
		return ['confirmed' => true];
	}

	private static function stored(DOMDocument $doc): bool {
		return (new \DOMXPath($doc))->query('/freesense/installedpackages/webgateway/schema')->length === 1;
	}
}
