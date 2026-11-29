<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\OpenVmTools;

use Closure;
use DOMDocument;
use FreeSense\Http\FormError;
use FreeSense\Http\Packages\PackageServiceStatus;
use FreeSense\System\CommandOutput;
use RuntimeException;

final readonly class Status implements PackageServiceStatus {
	private const string CHECK = '/usr/local/bin/vmware-checkvm';
	private const string SERVICE = '/usr/local/etc/rc.d/vmware-guestd';

	public function __construct(private Closure $query = CommandOutput::read(...)) {}

	public function values(): array {
		$state = $this->observed();
		return ['state'=>$state,'revision'=>hash('sha256','open-vm-tools:'.$state)];
	}

	/** The 1.2 service entry in Status > Services. */
	public function serviceState(): string {
		$state = $this->observed();
		return in_array($state, ['running', 'stopped', 'disabled'], true) ? $state : 'unavailable';
	}

	private function observed(): string {
		try {
			$vmware = $this->exitStatus(self::CHECK);
			if ($vmware === 1) return 'not_vmware';
			if ($vmware !== 0) return 'unavailable';
			$running = $this->exitStatus(self::SERVICE,'onestatus');
			if ($running === 0) return 'running';
			if ($running !== 1) return 'unavailable';
			return match ($this->exitStatus(self::SERVICE,'enabled')) {
				0 => 'stopped', 1 => 'disabled', default => 'unavailable',
			};
		} catch (RuntimeException) {
			return 'unavailable';
		}
	}

	private function exitStatus(string ...$command): int {
		return ($this->query)(['/usr/bin/timeout','-s','KILL','2',...$command],1024)->exitCode;
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		$allowed = match ($operation) {
			'start' => 'stopped', 'stop', 'restart' => 'running',
			default => throw new FormError(404,'unknown_operation','Unknown VMware guest service operation.'),
		};
		$before = $this->values();
		if ($before['state'] !== $allowed || !hash_equals($before['revision'],$fields['revision'] ?? '')) {
			throw new FormError(409,'revision_conflict','VMware Guest Tools changed state. Refresh before continuing.');
		}
		try {
			$exit = ($this->query)(['/usr/bin/timeout','-f','-s','KILL','15',self::SERVICE,$operation],1024)->exitCode;
		} catch (RuntimeException) {
			$exit = 1;
		}
		$after = $this->values();
		if ($exit !== 0 || $after['state'] !== ($operation === 'stop' ? 'stopped' : 'running')) {
			throw new FormError(503,'guest_service_unavailable','The VMware guest service did not reach the requested state.');
		}
		return $after;
	}
}
