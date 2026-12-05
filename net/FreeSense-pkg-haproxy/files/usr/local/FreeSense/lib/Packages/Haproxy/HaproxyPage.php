<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Haproxy;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\IdentityAwarePackagePage;
use FreeSense\System\LocalAdministrator;
use FreeSense\Http\Packages\PackageRefused;
use InvalidArgumentException;

/**
 * One management page of the package: its forms are the tabs, its commands are `save<Form>`, `remove<Form>`, `copy<Form>`, `move<Form>` and
 * `toggleFrontends` (lists) and `apply`. Saving changes the configuration only; `apply` writes the files, checks them with haproxy and
 * restarts it, as the pinned package did when its changes were applied.
 */
abstract class HaproxyPage implements IdentityAwarePackagePage {
	/** The caller, once the registration handed it over; without it the caller holds no strong grant. */
	private ?ApiIdentity $identity = null;

	public function forIdentity(ApiIdentity $identity): static {
		$page = clone $this;
		$page->identity = $identity;
		return $page;
	}

	/** Whether the caller holds the grant for raw directives and Lua. */
	protected function mayAdvanced(): bool {
		return $this->identity?->holdsStrong(Raw::GRANT) === true;
	}

	/** The page id of {@see Spec}: haproxy, haproxy-frontends, haproxy-backends or haproxy-files. */
	abstract protected function page(): string;

	public function __construct(private readonly ?ConfigurationStore $store = null, private readonly ?Service $service = null, private readonly ?RawTrust $trust = null) {}

	protected function trust(): RawTrust {
		return $this->trust ?? new RawTrust();
	}

	protected function store(): ConfigurationStore {
		return $this->store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	protected function service(): Service {
		return $this->service ?? new Service();
	}

	/** The operation name of a form command, for example `saveFrontends`. */
	public static function operation(string $verb, string $form): string {
		return $verb . ucfirst($form);
	}

	public static function revision(DOMDocument $doc): string {
		return hash('sha256', json_encode(Service::data($doc), JSON_THROW_ON_ERROR));
	}

	/** Layout, choices and current data of each form of this page. */
	public function values(): array {
		$doc = $this->store()->document();
		$context = Context::fromDocument($doc);
		$forms = [];
		$kinds = [];
		foreach (Spec::pageForms($this->page()) as $id => $form) {
			$fields = [];
			foreach ($form['fields'] as $name => $field) {
				$entry = ['type' => $field['type'], 'label' => $field['label']];
				foreach (['single'] as $flag) {
					if (isset($field[$flag])) {
						$entry[$flag] = $field[$flag];
					}
				}
				if ($field['type'] === 'e') {
					$entry['choices'] = $field['choices'];
				} elseif ($field['type'] === 'r') {
					$entry['kind'] = $field['kind'];
					$kinds[$field['kind']] = true;
				} elseif ($field['type'] === 'rows') {
					$entry['fields'] = array_map(static function (array $member) use (&$kinds): array {
						if ($member['type'] === 'r') {
							$kinds[$member['kind']] = true;
						}
						return array_intersect_key($member, array_flip(['type', 'label', 'choices', 'kind', 'single']));
					}, $field['fields']);
					if (isset($field['map'])) {
						$entry['map'] = $field['map'];
					}
				}
				$fields[$name] = $entry;
			}
			$forms[$id] = ['kind' => $form['kind'], 'tab' => $form['tab'], 'title' => $form['title'], 'item' => $form['item'] ?? null,
				'columns' => $form['columns'] ?? [], 'sections' => $form['sections'], 'fields' => $fields,
				'defaults' => array_filter(array_map(static fn(array $field): ?string => $field['type'] === 'e' ? $field['default'] : null, $form['fields']), static fn(?string $value): bool => $value !== null),
				'data' => Store::read($doc, $id), 'save' => self::operation('save', $id), 'remove' => $form['kind'] === 'list' ? self::operation('remove', $id) : null,
				'copy' => $form['kind'] === 'list' && $id !== 'files' ? self::operation('copy', $id) : null, 'move' => $form['kind'] === 'list' && $id !== 'files' ? self::operation('move', $id) : null,
				'toggle' => $id === 'frontends' ? 'toggleFrontends' : null];
		}
		$suggestions = [];
		foreach (array_keys($kinds) as $kind) {
			$suggestions[$kind] = $context->suggestions($kind);
		}
		return ['revision' => self::revision($doc), 'page' => $this->page(), 'forms' => $forms, 'suggestions' => $suggestions, 'catalog' => $this->catalog(),
			'master' => Service::enabled($doc), 'service' => PHP_OS === 'FreeBSD' ? $this->service()->status($doc) : ['state' => 'unavailable', 'running' => false],
			'advanced' => ['grant' => Raw::GRANT, 'held' => $this->mayAdvanced(), 'present' => Raw::items(Service::data($doc)) !== [],
				'confirmed' => $this->trust()->trusted(Service::data($doc)), 'confirmedBy' => $this->trust()->confirmedBy(), 'fields' => Raw::fieldNames()],
			'issues' => (new Renderer(Service::data($doc), $context, new Material(), '/', null, rawConfirmed: $this->trust()->trusted(Service::data($doc))))->render()->issues];
	}

	/** What the browser needs to label the parameters of an ACL expression or an action. */
	private function catalog(): array {
		if (!in_array($this->page(), ['haproxy-frontends', 'haproxy-backends'], true)) {
			return [];
		}
		return ['acls' => array_map(static fn(array $acl): array => ['fields' => array_map(static fn(array $field): array => [$field[1], $field[2]], $acl['fields'] ?? []), 'none' => !empty($acl['none']),
			'case' => !empty($acl['case']), 'mode' => $acl['mode']], Catalog::acls()),
			'actions' => array_map(static fn(array $action): array => ['fields' => array_map(static fn(array $field): array => [$field[1], $field[2]], $action['fields'])], Catalog::actions()),
			'backends' => Context::fromDocument($this->store()->document())->backends];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (($fields['revision'] ?? null) !== self::revision($doc)) {
			throw new DomainException('The load balancer configuration changed. Reload the page.');
		}
		unset($fields['revision']);
		if ($operation === 'confirmAdvanced') {
			if (!$this->mayAdvanced()) {
				throw new PackageRefused('Confirming raw directives and Lua needs the HAProxy advanced privilege.');
			}
			$this->trust()->confirm(Service::data($doc), $this->identity->username);
			return ['revision' => self::revision($doc), 'confirmed' => true];
		}
		if ($operation === 'apply') {
			return $this->apply($doc, false);
		}
		if ($operation === 'restart' && $this->page() === 'haproxy') {
			return $this->apply($doc, true);
		}
		foreach (Spec::pageForms($this->page()) as $id => $form) {
			if ($operation === self::operation('save', $id)) {
				$before = Service::data($doc);
				$wasTrusted = $this->trust()->trusted($before);
				$raw = $this->mayAdvanced();
				$form['kind'] === 'record' ? Editor::saveRecord($doc, $fields, $raw) : Editor::saveEntry($doc, $id, $fields, $raw);
				$this->keepTrust($before, Service::data($doc), $wasTrusted, $raw);
				return ['revision' => self::revision($doc), 'saved' => true];
			}
			if ($form['kind'] !== 'list') {
				continue;
			}
			$position = $fields['id'] ?? null;
			if (in_array($operation, [self::operation('remove', $id), self::operation('copy', $id), self::operation('move', $id), 'toggleFrontends'], true) && !is_int($position)) {
				throw new InvalidArgumentException('Select the entry.');
			}
			$before = Service::data($doc);
			$wasTrusted = $this->trust()->trusted($before);
			if ($operation === self::operation('remove', $id)) {
				Editor::removeEntry($doc, $id, $position);
			} elseif ($operation === self::operation('copy', $id) && $id !== 'files') {
				Editor::copyEntry($doc, $id, $position);
			} elseif ($operation === self::operation('move', $id) && $id !== 'files') {
				Editor::moveEntry($doc, $id, $position, (string)($fields['direction'] ?? ''));
			} elseif ($operation === 'toggleFrontends' && $id === 'frontends') {
				Editor::toggleFrontend($doc, $position);
			} else {
				continue;
			}
			$this->keepTrust($before, Service::data($doc), $wasTrusted, $this->mayAdvanced());
			return ['revision' => self::revision($doc), 'saved' => true];
		}
		throw new InvalidArgumentException('Unknown HAProxy operation.');
	}

	/**
	 * A save keeps the confirmation of the raw content only when the content was confirmed before it and either a holder of the grant made the
	 * change or nothing was added. A holder's save never confirms content that was waiting for confirmation (for example from an import).
	 */
	private function keepTrust(array $before, array $after, bool $wasTrusted, bool $holder): void {
		if (!$wasTrusted || Raw::items($before) === Raw::items($after)) {
			return;
		}
		if ($holder || Raw::onlyRemoved($before, $after)) {
			$this->trust()->confirm($after, $holder ? $this->identity->username : ($this->trust()->confirmedBy() ?? 'unknown'));
		}
	}

	private function apply(DOMDocument $doc, bool $force): array {
		if ($this->service === null) {
			LocalAdministrator::requireFreeBsd();
		}
		return ['revision' => self::revision($doc)] + $this->service()->apply($doc, $force);
	}
}
