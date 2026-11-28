<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Network\LocalAddresses;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;

/** The System transaction owns the XML snapshot for each package action. */
final readonly class Settings implements PackagePage {
	private ConfigurationStore $store;
	private Closure $addresses;

	public function __construct(?ConfigurationStore $store = null, ?Closure $addresses = null, private ?ListenerService $service = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$this->addresses = $addresses ?? LocalAddresses::observed(...);
	}

	public function values(): array {
		return self::policy($this->store->document())->fields;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$before = self::policy($doc);
		if (($fields['revision'] ?? null) !== $before->fields['revision']) {
			throw new DomainException('TFTP listener settings changed. Reload before continuing.');
		}
		unset($fields['revision']);
		if ($operation === 'apply' && $fields === []) {
			LocalAdministrator::requireFreeBsd();
			($this->service ?? new ListenerService())->apply($before);
			return $before->fields;
		}
		if ($operation !== 'save') {
			throw new InvalidArgumentException('Unknown TFTP settings operation.');
		}
		$next = ListenerPolicy::fromFields($fields);
		if ($next->fields['enabled']) {
			$next->requireLocal(($this->addresses)());
		}
		if ($before->fields === $next->fields) {
			return $next->fields;
		}
		$packages = self::one($doc->documentElement, 'installedpackages') ?? $doc->documentElement->appendChild($doc->createElement('installedpackages'));
		$package = self::one($packages, 'tftpd') ?? $packages->appendChild($doc->createElement('tftpd'));
		$listener = $doc->createElement('listener');
		foreach (['enabled', 'address', 'blockSize', 'logging'] as $name) {
			$entry = $next->fields[$name];
			$listener->setAttribute($name, is_bool($entry) ? ($entry ? 'true' : 'false') : (string)$entry);
		}
		$package->replaceChildren($listener);
		return $next->fields;
	}

	public function apply(ListenerService $service): void {
		$this->store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
			$service->apply(self::policy($doc));
		});
	}

	private static function policy(DOMDocument $doc): ListenerPolicy {
		$packages = self::one($doc->documentElement, 'installedpackages');
		$package = $packages === null ? null : self::one($packages, 'tftpd');
		if ($package === null) {
			return ListenerPolicy::fromFields(['enabled' => false, 'address' => '127.0.0.1', 'blockSize' => 512, 'logging' => false]);
		}
		$node = self::one($package, 'listener');
		if ($package->hasAttributes() || $package->childElementCount !== 1 || !$node || $node->attributes->length !== 4
			|| $node->hasChildNodes() || !preg_match('/\A[1-9][0-9]{2,4}\z/', $node->getAttribute('blockSize'))) {
			throw new InvalidArgumentException('Malformed saved TFTP listener settings.');
		}
		$flags = [];
		foreach (['enabled', 'logging'] as $name) {
			$flags[$name] = match ($node->getAttribute($name)) {
				'true' => true,
				'false' => false,
				default => throw new InvalidArgumentException('Malformed saved TFTP listener flags.'),
			};
		}
		return ListenerPolicy::fromFields($flags + ['address' => $node->getAttribute('address'), 'blockSize' => (int)$node->getAttribute('blockSize')]);
	}

	private static function one(DOMElement $parent, string $name): ?DOMElement {
		$nodes = (new DOMXPath($parent->ownerDocument))->query('./*[local-name()="' . $name . '"]', $parent);
		$one = $nodes->item(0);
		if ($nodes->length > 1 || ($one !== null && $one->namespaceURI !== null)) {
			throw new InvalidArgumentException('Ambiguous saved TFTP listener settings.');
		}
		return $one;
	}
}
