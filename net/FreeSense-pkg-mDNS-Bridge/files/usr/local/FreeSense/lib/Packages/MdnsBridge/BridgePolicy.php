<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\MdnsBridge;

use DOMDocument;
use FreeSense\Network\MdnsConfiguration;
use FreeSense\Http\FormConditions;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** A global discovery policy for explicitly selected internal router interfaces. */
final readonly class BridgePolicy {
	private function __construct(public bool $enabled, public array $roles, public string $family,
		public string $filterMode, public array $filters) {}

	public static function fromFields(array $fields): self {
		$registration = PackageRegistration::installed(dirname(__DIR__, 4));
		$command = $registration['mdns-bridge']->commands['package.mdns-bridge.save'] ?? null;
		if ($command === null) {
			throw new RuntimeException('The registered mDNS bridge settings are unavailable.');
		}
		$schema = $command['fields'];
		unset($schema['revision']);
		if (array_diff_key($fields, $schema) || array_diff_key($schema, $fields)) {
			throw new InvalidArgumentException('Supply the registered bridge settings.');
		}
		$values = [];
		foreach ($schema as $name => $field) {
			try {
				$values[$name] = ScalarInput::normalize($fields[$name], $field, false);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name, $error->getMessage());
			}
		}
		foreach (FormConditions::errors($command['checks'], $values) as $name => $message) {
			throw new InvalidField($name, $message);
		}
		return new self(...$values);
	}

	public function fields(): array {
		return ['enabled' => $this->enabled, 'roles' => $this->roles, 'family' => $this->family,
			'filterMode' => $this->filterMode, 'filters' => $this->filters];
	}

	public function requireConfiguration(DOMDocument $doc): void {
		if (!$this->enabled) {
			return;
		}
		if (MdnsConfiguration::avahiReflects($doc)) {
			throw new InvalidField('enabled', 'Disable Avahi reflection before enabling mDNS Bridge.');
		}
		try {
			InterfaceBinding::internalDevices($doc, $this->roles);
		} catch (InvalidArgumentException) {
			throw new InvalidField('roles', 'Select enabled, separately assigned internal interfaces.');
		}
	}
}
