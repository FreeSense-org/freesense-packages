<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\SyslogNg;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\PackageQueryPage;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

final readonly class LogViewer implements PackageQueryPage {
	private Closure $approved;
	private Closure $approvedSet;

	public function __construct(?Closure $approved = null, ?Closure $approvedSet = null) {
		$this->approved = $approved ?? static fn(): ?array => self::service()->approvedLog();
		$this->approvedSet = $approvedSet ?? static fn(): ?array => self::service()->approvedLogSet();
	}

	private static function service(): SyslogService {
		$store = new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		return new SyslogService($store);
	}

	public function values(): array {
		return $this->queryValues([]);
	}

	public function queryValues(array $query): array {
		$filter = $query['filter'] ?? '';
		$inverse = ($query['mode'] ?? 'include') === 'exclude';
		$limit = $query['limit'] ?? 50;
		if ($inverse && $filter === '') throw new InvalidField('filter', 'Enter a filter for inverse matching.');
		try {
			$includeArchives = ($query['archives'] ?? 'current') === 'include';
			$approved = $includeArchives ? ($this->approvedSet)() : ($this->approved)();
			if ($approved === null) return ['state' => 'unavailable', 'rows' => [], 'partial' => false, 'reasons' => []];
			$rows = $includeArchives ? LogCollection::read($approved, $filter, $inverse, $limit)
				: LogSnapshot::read($approved, $filter, $inverse, $limit);
			return ['state' => 'ready'] + $rows;
		} catch (RuntimeException $failure) {
			throw new FormError(503, 'log_unavailable', 'The approved Syslog-ng log is unavailable. Refresh to try again.');
		}
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new InvalidArgumentException('The Syslog-ng viewer is read-only.');
	}
}
