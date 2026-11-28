<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Lldp;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\System\CommandOutput;
use RuntimeException;

final readonly class Status implements PackagePage {
	private const int LIMIT = 65536;
	private Closure $observe;

	public function __construct(private Closure $query = CommandOutput::read(...), ?Closure $observe = null) {
		$this->observe = $observe ?? static function (): array {
			$store = new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
			return (new LldpService($store))->status();
		};
	}

	public function values(): array {
		try {
			$before = ($this->observe)();
			if (!$before['running']) return ['state'=>$before['state'],'chassis'=>'','neighbors'=>''];
			$chassis = $this->detail('chassis');
			$neighbors = $this->detail('neighbors');
			if (($this->observe)() !== $before) throw new RuntimeException('The LLDP service changed during the status query.');
			return ['state'=>'running','chassis'=>$chassis,'neighbors'=>$neighbors];
		} catch (RuntimeException) {
			return ['state'=>'unavailable','chassis'=>'','neighbors'=>''];
		}
	}

	private function detail(string $kind): string {
		$result = ($this->query)(['/usr/bin/timeout','-s','KILL','2','/usr/local/sbin/lldpcli',
			'-u',LldpService::SOCKET,'show',$kind,'detail'],self::LIMIT);
		if ($result->exitCode !== 0 || preg_match('//u',$result->stdout) !== 1) {
			throw new RuntimeException('The LLDP status query is unavailable.');
		}
		return trim(preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/','',$result->stdout) ?? '');
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		throw new FormError(404,'unknown_operation','LLDP status accepts read requests.');
	}
}
