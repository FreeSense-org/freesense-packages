<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class GroupPage implements PackageQueryPage {
	private ControllerGroups $groups;

	public function __construct() {
		$this->groups = new ControllerGroups(new ControllerVault(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense'));
	}

	public function values(): array {
		return $this->groups->view();
	}

	public function queryValues(array $query): array {
		$view = $this->groups->view($query['target'] ?? 'all');
		$q = $query['q'] ?? '';
		if ($q !== '') $view['groups'] = array_values(array_filter($view['groups'], static fn(array $g): bool =>
			stripos($g['name'].' '.$g['description'], $q) !== false));
		return $view;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$this->groups->change($operation, $fields);
		return ['saved' => true];
	}
}
