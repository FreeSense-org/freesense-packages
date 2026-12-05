<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * One FreeRADIUS page. A list page (users, MACs, clients, interfaces) saves, removes and moves entries; a settings page saves its
 * single section. Apply writes the saved pages to radiusd and starts or reloads it. A secret is never returned; an empty secret
 * field keeps the saved one.
 */
abstract readonly class SectionPage implements PackagePage {
	protected ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?RadiusRuntime $runtime = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	abstract protected function page(): string;

	public function values(): array {
		$doc = $this->store->document();
		$page = $this->page();
		$out = ['revision' => RadiusSections::revision($doc, $page)];
		if (RadiusSections::page($page)['rows']) {
			$out['rows'] = array_map(static fn(array $row): array => RadiusSections::visible($row, $page), RadiusSections::rows($doc, $page));
		} else {
			$out += RadiusSections::visible(RadiusSections::one($doc, $page), $page);
		}
		if (RadiusSections::page($page)['rows']) {
			$out['defaults'] = RadiusSections::visible(RadiusSections::values(null, $page), $page);
		}
		if (in_array($page, ['eap', 'ldap', 'ldap2'], true)) {
			$out['availableCertificates'] = RadiusRuntime::choices($doc);
		}
		$out['running'] = ($this->runtime ?? new RadiusRuntime())->running();
		return $out;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$page = $this->page();
		if (($fields['revision'] ?? null) !== RadiusSections::revision($doc, $page)) {
			throw new DomainException('The FreeRADIUS settings changed. Reload before continuing.');
		}
		unset($fields['revision']);
		switch ($operation) {
			case 'save':
				$index = $fields['index'] ?? null;
				unset($fields['index']);
				$this->save($doc, $page, $index, $fields);
				break;
			case 'remove':
				RadiusSections::remove($doc, $page, (int)$fields['index']);
				break;
			case 'move':
				RadiusSections::move($doc, $page, (int)$fields['index'], (string)$fields['direction']);
				break;
			case 'apply':
				if ($this->runtime === null) {
					LocalAdministrator::requireFreeBsd();
				}
				return ['warnings' => ($this->runtime ?? new RadiusRuntime())->apply($doc), 'revision' => RadiusSections::revision($doc, $page)];
			default:
				throw new InvalidArgumentException('Unknown FreeRADIUS operation.');
		}
		return ['revision' => RadiusSections::revision($doc, $page)];
	}

	private function save(DOMDocument $doc, string $page, ?int $index, array $fields): void {
		$definition = RadiusSections::page($page);
		if ($definition['rows'] && $index !== null && !isset(RadiusSections::configs($doc, $definition['package'])[$index])) {
			throw new DomainException('The entry no longer exists.');
		}
		$current = $definition['rows'] && $index !== null ? RadiusSections::rows($doc, $page)[$index] : ($definition['rows'] ? RadiusSections::values(null, $page) : RadiusSections::one($doc, $page));
		$merged = $current;
		foreach ($definition['fields'] as $name => $field) {
			if (!array_key_exists($name, $fields)) {
				continue;
			}
			$value = $fields[$name];
			if ($field['kind'] === 'secret' && $value === '') {
				continue;
			}
			if ($field['kind'] === 'flag') {
				$merged[$name] = $value === true;
				continue;
			}
			if ($field['kind'] === 'enum' && !in_array($value, $field['choices'], true) && $value !== '') {
				throw new InvalidField($name, 'Choose one of the listed values.');
			}
			if ($field['kind'] === 'cert' && $value !== '' && $value !== 'none' && preg_match('/\A[0-9a-f]{13}\z/', $value) !== 1) {
				throw new InvalidField($name, 'Choose a certificate from the certificate manager.');
			}
			$merged[$name] = is_string($value) ? trim($value) : $value;
			if ($merged[$name] === '' && $field['kind'] === 'enum') {
				$merged[$name] = (string)($field['default'] ?? '');
			}
		}
		foreach ($definition['fields'] as $name => $field) {
			if (($field['required'] ?? false) && $field['kind'] !== 'flag' && $merged[$name] === '') {
				throw new InvalidField($name, 'This field is required.');
			}
		}
		Rules::check($page, $merged);
		RadiusSections::save($doc, $page, $index, array_intersect_key($merged, $fields) + array_intersect_key($merged, array_flip(array_keys($definition['fields']))));
	}
}
