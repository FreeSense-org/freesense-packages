<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\WebGateway;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Packages\IdentityAwarePackagePage;

/** One settings page of the Web Gateway: its values, and the save every page shares. The subclass names its page and may add commands. */
abstract readonly class FormPage implements IdentityAwarePackagePage {
	protected Gateway $gateway;

	public function __construct(?Gateway $gateway = null, protected ?ApiIdentity $identity = null) {
		$this->gateway = $gateway ?? new Gateway();
	}

	/** The same page for an authenticated caller: the raw fields follow the grant of the identity. */
	public function forIdentity(ApiIdentity $identity): static {
		return new static($this->gateway, $identity);
	}

	abstract protected function page(): string;

	public function values(): array {
		return $this->gateway->values($this->page(), null, $this->identity);
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if ($operation === 'save') {
			$result = $this->gateway->commit($doc, $this->page(), $fields, $this->identity);
			Hook::schedule();
			return $result;
		}
		return $this->command($operation, $fields, $doc);
	}

	protected function command(string $operation, array $fields, DOMDocument $doc): array {
		throw new \InvalidArgumentException('Unknown Web Gateway operation.');
	}
}
