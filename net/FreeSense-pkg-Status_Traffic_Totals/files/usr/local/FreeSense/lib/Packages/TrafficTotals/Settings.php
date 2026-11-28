<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\TrafficTotals;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\JsonInput;
use FreeSense\Config\XmlFields;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\LocalAdministrator;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use Throwable;

final readonly class Settings implements PackagePage {
	private const string FIRST = '00000000000000000000000000000000';
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	private static function validate(array $fields): array {
		return PackageRegistration::installed(dirname(__DIR__, 4))['traffic-totals']->draftFields('save', $fields);
	}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$node = $doc->documentElement;
		$xpath = new DOMXPath($doc);
		foreach (['installedpackages', 'traffictotals'] as $name) {
			$list = $xpath->query("./*[local-name()='$name']", $node);
			$next = $list->item(0);
			if ($list->length > 1 || $next?->namespaceURI !== null || $next?->hasAttributes()) {
				throw new InvalidArgumentException('Ambiguous Traffic Totals configuration.');
			}
			if ($next === null && !$create) {
				return null;
			}
			$node = $next ?? $node->appendChild($doc->createElement($name));
		}
		return $node;
	}

	public static function snapshot(DOMDocument $doc): array {
		$node = self::section($doc);
		$generation = $node === null ? self::FIRST : XmlFields::optionalText($node, 'generation');
		if (!is_string($generation) || !preg_match('/\A[0-9a-f]{32}\z/', $generation)) {
			throw new InvalidArgumentException('Invalid Traffic Totals database generation.');
		}
		$defaults = ['enabled' => false, 'period' => 'day', 'roles' => [], 'graph' => 'line', 'inverse' => true, 'cumulative' => false, 'startDay' => 1];
		if ($node !== null) {
			$saved = JsonInput::decode(XmlFields::optionalText($node, 'settings') ?? '', 8192);
			if (!$saved instanceof \stdClass) {
				throw new InvalidArgumentException('Invalid Traffic Totals settings.');
			}
			$defaults = get_object_vars($saved);
		}
		$fields = self::validate($defaults);
		$devices = $labels = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			$devices[$role] = $binding->device;
			$labels[$role] = $binding->field('descr') ?: strtoupper($role);
		}
		if (count($devices) > 128) {
			throw new InvalidArgumentException('Traffic Totals supports up to 128 assigned interfaces.');
		}
		return $fields + ['generation' => $generation, 'availableRoles' => array_keys($devices), 'roleDevices' => $devices, 'roleLabels' => $labels,
			'revision' => hash('sha256', json_encode([$generation, $fields, $devices, $labels], JSON_THROW_ON_ERROR))];
	}

	public function values(): array {
		$value = self::snapshot($this->store->document());
		return $value + ['history' => (new History())->read($value['generation'], $value['roleDevices'])];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$before = self::snapshot($doc);
		if (($fields['revision'] ?? null) !== $before['revision']) {
			throw new DomainException('Traffic Totals or its assigned interfaces changed. Refresh and review.');
		}
		unset($fields['revision']);
		if ($operation === 'apply' && !$fields) {
			LocalAdministrator::requireFreeBsd();
			(new Collector())->apply($before);
			return $before;
		}
		$generation = $before['generation'];
		if ($operation === 'save') {
			$fields = self::validate($fields);
			if (array_diff($fields['roles'], $before['availableRoles'])) {
				throw new InvalidField('roles', 'Choose currently assigned interfaces.');
			}
		} elseif ($operation === 'reset' && $fields === ['confirmation' => 'RESET']) {
			$fields = array_intersect_key($before, array_flip(['enabled', 'period', 'roles', 'graph', 'inverse', 'cumulative', 'startDay']));
			$generation = bin2hex(random_bytes(16));
		} else {
			throw new InvalidArgumentException('Unknown Traffic Totals operation or reset confirmation.');
		}
		$node = self::section($doc, true);
		$node->textContent = '';
		$node->appendChild($doc->createElement('generation', $generation));
		$node->appendChild($doc->createElement('settings'))->appendChild($doc->createTextNode(json_encode($fields, JSON_THROW_ON_ERROR)));
		return self::snapshot($doc);
	}

	public function reconcile(Collector $service): void {
		$this->store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
			try {
				$service->apply(self::snapshot($doc));
			} catch (Throwable $failure) {
				$service->stop();
				throw $failure;
			}
		});
	}
}
