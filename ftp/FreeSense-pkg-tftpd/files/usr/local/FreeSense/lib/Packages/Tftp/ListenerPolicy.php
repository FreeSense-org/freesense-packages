<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Tftp;

use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\ScalarInput;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** One explicit local UDP listener, with fixed download-only filename rules. */
final readonly class ListenerPolicy {
	private function __construct(public array $fields) {}

	public static function fromFields(array $fields): self {
		$registration = PackageRegistration::installed(dirname(__DIR__, 4));
		$schema = $registration['tftp-settings']->commands['package.tftp-settings.save']['fields'] ?? null;
		if (!is_array($schema)) {
			throw new RuntimeException('The TFTP settings schema is unavailable.');
		}
		unset($schema['revision']);
		if (array_diff_key($fields, $schema) || array_diff_key($schema, $fields)) {
			throw new InvalidArgumentException('Supply the registered TFTP listener settings.');
		}
		$values = [];
		foreach ($schema as $name => $field) {
			try {
				$values[$name] = ScalarInput::normalize($fields[$name], $field, false);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name, $error->getMessage());
			}
		}
		$values['address'] = inet_ntop(inet_pton($values['address']));
		$values['revision'] = hash('sha256', json_encode($values, JSON_THROW_ON_ERROR));
		return new self($values);
	}

	public static function fromReceipt(array $record): self {
		$revision = $record['revision'] ?? null;
		unset($record['revision']);
		$policy = self::fromFields($record);
		if ($revision !== $policy->fields['revision']) {
			throw new RuntimeException('The confirmed TFTP settings are invalid.');
		}
		return $policy;
	}

	public function requireLocal(array $addresses): void {
		$address = inet_pton($this->fields['address']);
		foreach ($addresses as $local) {
			if (is_string($local) && @inet_pton($local) === $address) {
				return;
			}
		}
		throw new InvalidField('address', 'Select an address currently configured on this appliance.');
	}

	public function endpoint(): string {
		$address = $this->fields['address'];
		return str_contains($address, ':') ? "[$address]:69" : "$address:69";
	}

	public function arguments(string $root, string $map): array {
		$args = ['-L', str_contains($this->fields['address'], ':') ? '-6' : '-4', '-s', '-p', '-u', 'nobody',
			'-m', $map, '-a', $this->endpoint(), '-B', (string)$this->fields['blockSize']];
		if ($this->fields['logging']) {
			$args[] = '-v';
		}
		return [...$args, $root];
	}
}
