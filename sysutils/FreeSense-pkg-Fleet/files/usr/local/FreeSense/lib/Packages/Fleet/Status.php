<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Http\Packages\PackagePage;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\InvalidField;

final readonly class Status implements PackagePage {
	private ConfigurationStore $store;

	/** $controller replaces the pinned TLS client in tests. */
	public function __construct(?ConfigurationStore $store = null, private ?\Closure $controller = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		try {
			$files = new NodeFiles($this->store->directory);
			$doc = $this->store->document();
			$member = MonitorAccess::membership($doc);
			if ($member !== null) {
				$identity = $files->identity();
				if ($identity === null || ($identity['retiring'] ?? false) || $identity['membership']['node'] !== $member['public']['node'] || $identity['key_id'] !== $member['id']) {
					throw new \RuntimeException('Fleet identity differs.');
				}
				MonitorAccess::requireCredential($doc,$member['id'],$identity['verifier']);
				return ['state'=>'enrolled','management'=>'Transport pending','fingerprint'=>$identity['controller_fingerprint'],...$member['public']];
			}
			$pending = $files->journal();
			if ($pending !== null) return ['state'=>$pending['stage'],'code'=>$pending['code']];
			$raw = $files->read($files->seed);
			if ($raw === null) return ['state'=>'not enrolled'];
			$seed = FactorySeed::parse($raw,time());
			return ['state'=>'seed ready','mode'=>$seed->mode,'transport'=>$seed->transport,'controller'=>'https://' . $seed->authority];
		} catch (\Throwable) {
			return ['state'=>'needs attention'];
		}
	}

	public static function consoleSummary(string $directory): ?string {
		$status = (new self(new ConfigurationStore($directory)))->values();
		return match ($status['state']) {
			'enrolled' => 'Fleet monitor enrolled. Management transport pending.',
			'completing' => 'Fleet enrollment completing.',
			'awaiting approval' => 'Fleet awaiting controller approval.',
			'needs attention' => 'Fleet enrollment needs attention.',
			default => null
		};
	}

	/** The web join flow. Network steps run inside the configuration transaction, so the pinned client keeps its 8 second limit per request. */
	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		try {
			if ($operation === 'check') return NodeJoin::check($fields['invitation'], $fields['join_key'] ?? '');
			$files = new NodeFiles($this->store->directory);
			$node = new NodeEnrollment($this->store, $this->controller, new SystemInfo(), static fn(callable $change) => $change($doc));
			switch ($operation) {
				case 'join': $this->join($node, $files, $fields); break;
				case 'resume':
					if ($node->resume()) return $this->values() + ['settle' => true];
					break;
				case 'cancel': $node->cancel(); break;
				case 'discard': $node->discard(); break;
				case 'leave': $node->leave(); break;
				default: throw new \InvalidArgumentException('Unknown Fleet operation.');
			}
			return $this->values();
		} catch (\InvalidArgumentException $error) {
			throw $error;
		} catch (\RuntimeException $error) {
			throw new \InvalidArgumentException($error->getMessage());
		} catch (\Throwable) {
			throw new \InvalidArgumentException('Fleet enrollment failed. Verify the invitation, PHP sodium support and the controller.');
		}
	}

	private function join(NodeEnrollment $node, NodeFiles $files, array $fields): void {
		$invitation = $fields['invitation'] ?? '';
		$key = trim($fields['join_key'] ?? '');
		if ($invitation === '') {
			if ($this->values()['state'] !== 'seed ready') throw new InvalidField('invitation', 'Paste the invitation from the controller.');
			$node->request($key !== '' ? $key : null);
			return;
		}
		[$json, $typed] = NodeJoin::seed($invitation, $key);
		$previous = NodeJoin::stage($files, $json);
		try {
			$node->request($typed);
		} catch (\Throwable $error) {
			NodeJoin::unstage($files, $previous);
			throw $error;
		}
	}
}
