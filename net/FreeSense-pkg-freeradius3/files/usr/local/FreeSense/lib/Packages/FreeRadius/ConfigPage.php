<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\FreeRadius;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Packages\PackagePage;
use InvalidArgumentException;

/** Services > FreeRADIUS > View Config: the files that Apply would write, with every secret masked, and the entries that are refused. */
final readonly class ConfigPage implements PackagePage {
	private ConfigurationStore $store;

	public function __construct(?ConfigurationStore $store = null, private ?RadiusRuntime $runtime = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		$rendered = RadiusRenderer::render($this->store->document(), true);
		return ['files' => $rendered['files'], 'warnings' => $rendered['warnings'], 'running' => ($this->runtime ?? new RadiusRuntime())->running()];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The FreeRADIUS configuration view has no operations.');
	}
}
