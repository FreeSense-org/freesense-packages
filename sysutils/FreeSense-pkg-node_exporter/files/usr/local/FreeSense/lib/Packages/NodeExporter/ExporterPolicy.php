<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\NodeExporter;

use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\ScalarInput;
use InvalidArgumentException;
use RuntimeException;

/* Only the package's registered schema can produce native exporter arguments. */
final readonly class ExporterPolicy {
	private function __construct(public array $fields) {}

	public static function fromReceipt(array $receipt): self {
		$revision = $receipt['revision'] ?? null;
		unset($receipt['revision']);
		$policy = self::fromFields($receipt);
		if ($revision !== $policy->fields['revision']) {
			throw new RuntimeException('Exporter receipt does not match its settings.');
		}
		return $policy;
	}

	public function arguments(): array {
		return ['--web.listen-address=127.0.0.1:' . $this->fields['port'], '--collector.disable-defaults', '--log.level=error',
			...array_map(static fn(string $name): string => '--collector.' . $name, $this->fields['collectors'])];
	}

	public static function fromFields(array $fields): self {
		$registry = PackageRegistration::installed(dirname(__DIR__, 4));
		$schema = $registry['node-exporter']->commands['package.node-exporter.save']['fields'] ?? null;
		if (!is_array($schema)) {
			throw new RuntimeException('The exporter settings schema is unavailable.');
		}
		unset($schema['revision']);
		if (array_diff_key($fields, $schema) || array_diff_key($schema, $fields)) {
			throw new InvalidArgumentException('Submit the registered exporter settings.');
		}
		$values = [];
		foreach ($schema as $key => $descriptor) {
			$values[$key] = ScalarInput::normalize($fields[$key], $descriptor, false);
		}
		sort($values['collectors'], SORT_STRING);
		$values['revision'] = hash('sha256', json_encode($values, JSON_THROW_ON_ERROR));
		return new self($values);
	}
}
