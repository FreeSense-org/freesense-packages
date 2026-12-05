<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Frr;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\IdentityAwarePackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Http\Packages\RawGate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/**
 * One management page of the package: its forms are the tabs, its commands are `save<Form>`, `remove<Form>` (lists) and `apply`.
 * Saving changes the configuration only; `apply` writes the daemon files and reloads FRR, as the pinned package did on save.
 */
abstract class FormPage implements IdentityAwarePackagePage {
	/** The caller, once the registration handed it over; without it the caller holds no strong grant. */
	private ?ApiIdentity $identity = null;

	public function forIdentity(ApiIdentity $identity): static {
		$page = clone $this;
		$page->identity = $identity;
		return $page;
	}

	/** The page id of {@see Spec}: frr, frr-bgp, frr-ospf, frr-ospf6, frr-rip or frr-bfd. */
	abstract protected function page(): string;

	public function __construct(private readonly ?ConfigurationStore $store = null, private readonly ?Service $service = null, private readonly ?RawGate $gate = null) {}

	private function gate(): RawGate {
		return $this->gate ?? Raw::gate();
	}

	private function store(): ConfigurationStore {
		return $this->store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	/** The operation name of a form command, for example `saveBgpNeighbors`. */
	public static function operation(string $verb, string $form): string {
		return $verb . ucfirst($form);
	}

	public static function revision(DOMDocument $doc): string {
		return hash('sha256', json_encode([Service::data($doc), InterfaceBinding::diagnosticAssignments($doc)], JSON_THROW_ON_ERROR));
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
						return array_intersect_key($member, array_flip(['type', 'label', 'choices', 'kind']));
					}, $field['fields']);
				}
				$fields[$name] = $entry;
			}
			$forms[$id] = ['kind' => $form['kind'], 'tab' => $form['tab'], 'title' => $form['title'], 'item' => $form['item'] ?? null,
				'columns' => $form['columns'] ?? [], 'sections' => $form['sections'], 'fields' => $fields,
				'defaults' => ($form['defaults'] ?? []) + array_filter(array_map(static fn(array $field): ?string => $field['type'] === 'e' ? $field['default'] : null, $form['fields']), static fn(?string $value): bool => $value !== null),
				'data' => Store::visible($doc, $id), 'save' => self::operation('save', $id), 'remove' => $form['kind'] === 'list' ? self::operation('remove', $id) : null];
		}
		$suggestions = [];
		foreach (array_keys($kinds) as $kind) {
			$suggestions[$kind] = $context->suggestions($kind);
		}
		return ['revision' => self::revision($doc), 'page' => $this->page(), 'forms' => $forms, 'suggestions' => $suggestions,
			'master' => (Store::read($doc, 'global')['enable'] ?? '') !== '',
			'advanced' => $this->gate()->status(Raw::items($doc), $this->identity, Raw::FIELDS),
			'issues' => Service::rawTrusted($doc, $this->gate()) ? [] : ['The raw configuration is waiting for confirmation and is not used.']];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (($fields['revision'] ?? null) !== self::revision($doc)) {
			throw new DomainException('The routing configuration changed. Reload the page.');
		}
		unset($fields['revision']);
		if ($operation === 'confirmAdvanced') {
			$by = $this->gate()->requireHolder($this->identity, 'Confirming the raw configuration needs the FRR advanced privilege.');
			$this->gate()->confirm(Raw::items($doc), $by);
			return ['revision' => self::revision($doc), 'confirmed' => true];
		}
		if ($operation === 'apply') {
			return $this->apply($doc, false);
		}
		if ($operation === 'restart' && $this->page() === 'frr') {
			return $this->apply($doc, true);
		}
		foreach (Spec::pageForms($this->page()) as $id => $form) {
			if ($operation === self::operation('save', $id)) {
				$before = Raw::items($doc);
				$wasTrusted = $this->gate()->trusted($before);
				if ($id === 'raw' && !$this->gate()->held($this->identity)) {
					$fields = RawGate::carry($fields, Store::read($doc, 'raw'), Raw::FIELDS);
				}
				$form['kind'] === 'record' ? Editor::saveRecord($doc, $id, $fields) : Editor::saveEntry($doc, $id, $fields);
				$this->gate()->keep($before, Raw::items($doc), $wasTrusted, $this->identity);
				return ['revision' => self::revision($doc), 'saved' => true];
			}
			if ($form['kind'] === 'list' && $operation === self::operation('remove', $id)) {
				if (!isset($fields['id']) || !is_int($fields['id'])) {
					throw new InvalidArgumentException('Select the entry to remove.');
				}
				Editor::removeEntry($doc, $id, $fields['id']);
				return ['revision' => self::revision($doc), 'saved' => true];
			}
		}
		throw new InvalidArgumentException('Unknown FRR operation.');
	}

	private function apply(DOMDocument $doc, bool $force): array {
		LocalAdministrator::requireFreeBsd();
		$message = ($this->service ?? new Service(gate: $this->gate, running: static fn(array $daemons): bool => array_all($daemons,
			static fn(string $daemon): bool => is_dir('/var/run/frr') && is_file('/var/run/frr/' . $daemon . '.pid'))))->apply($doc, $force);
		return ['revision' => self::revision($doc), 'message' => $message];
	}
}
