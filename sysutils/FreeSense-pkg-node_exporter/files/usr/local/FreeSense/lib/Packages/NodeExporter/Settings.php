<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NodeExporter;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/* Own the saved settings independently of other packages and the upstream service. */
final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?ExporterService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		return $this->fromDocument($this->store->document());
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$rev = $fields['revision'] ?? null;
		if (!is_string($rev) || !preg_match('/\A[0-9a-f]{64}\z/', $rev)) {
			throw new InvalidArgumentException('Reload the current exporter settings.');
		}
		unset($fields['revision']);
		$before = $this->fromDocument($doc);
		if ($before['revision'] !== $rev) {
			throw new DomainException('Exporter settings changed. Reload before continuing.');
		}
		if ($operation === 'apply' && $fields === []) {
			LocalAdministrator::requireFreeBsd();
			($this->service ?? new ExporterService())->apply(ExporterPolicy::fromReceipt($before));
			return $before;
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown exporter operation.');
		}
		$values = ExporterPolicy::fromFields($fields)->fields;
		if ($before === $values) {
			return $values;
		}
		$root = $doc->documentElement;
		$packages = $this->one($root, 'installedpackages') ?? $root->appendChild($doc->createElement('installedpackages'));
		$node = $this->one($packages, 'nodeexporter') ?? $packages->appendChild($doc->createElement('nodeexporter'));
		$config = $doc->createElement('config');
		if ($values['enabled']) {
			$config->appendChild($doc->createElement('enable', 'on'));
		}
		$config->appendChild($doc->createElement('listen_iface', 'lo0'));
		$config->appendChild($doc->createElement('listen_port', (string)$values['port']));
		$config->appendChild($doc->createElement('collectors', implode(',', $values['collectors'])));
		$node->replaceChildren($config);
		return $values;
	}

	public function reconcile(ExporterService $service, ?string $revision = null): array {
		return $this->store->withLockedDocument(function (DOMDocument $doc) use ($service, $revision): array {
			$values = $this->fromDocument($doc);
			if ($revision !== null && $revision !== $values['revision']) {
				throw new DomainException('Exporter settings changed. Reload before applying.');
			}
			$service->apply(ExporterPolicy::fromReceipt($values));
			return $values;
		});
	}

	private function fromDocument(DOMDocument $doc): array {
		$packages = $this->one($doc->documentElement, 'installedpackages');
		$node = $packages === null ? null : $this->one($packages, 'nodeexporter');
		if ($node === null) {
			return ExporterPolicy::fromFields(['enabled' => false, 'port' => 9100, 'collectors' => ['cpu', 'time']])->fields;
		}
		$config = $this->one($node, 'config');
		if ($config === null || $node->childElementCount !== 1 || $node->hasAttributes() || $config->hasAttributes()) {
			throw new InvalidArgumentException('Malformed exporter configuration.');
		}
		$data = [];
		foreach ($config->childNodes as $field) {
			if ($field->nodeType === XML_TEXT_NODE && trim($field->nodeValue) === '') {
				continue;
			}
			if (!$field instanceof DOMElement || $field->namespaceURI !== null || $field->hasAttributes()
				|| $field->childElementCount !== 0 || isset($data[$field->tagName])
				|| !in_array($field->tagName, ['enable', 'listen_iface', 'listen_port', 'collectors'], true)) {
				throw new InvalidArgumentException('Unsupported exporter configuration field.');
			}
			$data[$field->tagName] = $field->textContent;
		}
		$port = $data['listen_port'] ?? '';
		if (($data['listen_iface'] ?? null) !== 'lo0' || ($data['enable'] ?? 'on') !== 'on'
			|| !preg_match('/\A[1-9][0-9]{0,4}\z/', $port)) {
			throw new InvalidArgumentException('Exporter requires an explicit loopback listener and numeric port.');
		}
		return ExporterPolicy::fromFields(['enabled' => isset($data['enable']), 'port' => (int)$port,
			'collectors' => explode(',', $data['collectors'] ?? '')])->fields;
	}

	private function one(DOMElement $parent, string $name): ?DOMElement {
		$nodes = (new DOMXPath($parent->ownerDocument))->query('./*[local-name()="' . $name . '"]', $parent);
		$element = $nodes->item(0);
		if ($nodes->length > 1 || ($element !== null && $element->namespaceURI !== null)) {
			throw new InvalidArgumentException('Ambiguous exporter configuration.');
		}
		return $element;
	}

}
