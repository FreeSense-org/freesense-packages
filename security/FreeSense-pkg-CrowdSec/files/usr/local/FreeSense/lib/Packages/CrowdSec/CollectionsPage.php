<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\CrowdSec;

use DOMDocument;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Validation\InvalidField;

/** Services > CrowdSec > Collections: the installed collections, parsers and scenarios of the hub; collections can be installed and removed. */
final readonly class CollectionsPage implements PackagePage {
	private CrowdSecService $service;

	public function __construct(?CrowdSecService $service = null) {
		$this->service = $service ?? new CrowdSecService();
	}

	public function values(): array {
		$cli = $this->service->cli();
		$lists = [];
		foreach (CrowdSecCli::HUB as $kind) {
			$lists[$kind] = $this->service->native() ? $cli->hub($kind) : null;
		}
		return ['running' => $this->service->running(), 'available' => $lists['collections'] !== null,
			'collections' => $lists['collections'] ?? [], 'parsers' => $lists['parsers'] ?? [], 'scenarios' => $lists['scenarios'] ?? []];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		if (!in_array($operation, ['install', 'remove'], true)) throw new \LogicException('Unknown CrowdSec operation.');
		$name = trim($fields['name']);
		if (preg_match(CrowdSecCli::ITEM, $name) !== 1) throw new InvalidField('name', 'Enter a collection name such as crowdsecurity/linux.');
		if (!$this->service->native()) throw new PackageRefused('Collections can be changed on a running appliance only.');
		if (!$this->service->cli()->change('collections', $operation, $name)) {
			throw new PackageRefused($operation === 'install' ? 'The collection could not be installed. Check the name and the internet connection.' : 'The collection could not be removed.');
		}
		// The engine reads parsers and scenarios at start.
		if ($this->service->running()) {
			$this->service->restart();
		}
		return ['changed' => true];
	}
}
