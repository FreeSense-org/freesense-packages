<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\Packages\PackageFileReader;
use FreeSense\Http\Packages\PackageQueryPage;

final readonly class BackupPage implements PackageFileReader, PackageQueryPage {
	private BackupArchive $archive;

	public function __construct() {
		$configDir = getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense';
		$this->archive = new BackupArchive(new ControllerVault($configDir),$configDir);
	}

	public function values(): array {
		return $this->archive->view();
	}

	public function queryValues(array $query): array {
		if (isset($query['preview']) || isset($query['node'])) {
			if (isset($query['first']) || isset($query['second'])) throw new \DomainException('Choose one archive operation.');
			return $this->archive->restorePreview($query['preview'] ?? '',$query['node'] ?? '');
		}
		if (isset($query['first']) || isset($query['second'])) return $this->archive->compare($query['first'] ?? '',$query['second'] ?? '');
		$view = $this->values();
		$text = $query['q'] ?? '';
		if ($text !== '') {
			foreach (['archives','nodes'] as $list) {
				$view[$list] = array_values(array_filter($view[$list],static fn(array $row): bool => stripos($row['label'],$text) !== false));
			}
		}
		return $view;
	}

	public function execute(string $operation,array $fields,DOMDocument $doc): array {
		if ($operation === 'collect') return $this->archive->collect($fields['node']);
		$this->archive->change($operation,$fields);
		return ['saved'=>true];
	}

	public function download(string $filename): ?FileAttachment {
		return $this->archive->download($filename);
	}
}
