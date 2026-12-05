<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\NodeReplicaVault;
use InvalidArgumentException;
use RuntimeException;

/** The recovery key, the copy settings and the recovery of a replacement controller from a firewall's copy archive. */
final readonly class ControllerRecovery {
	private const int ENVELOPE_LIMIT = 128;
	private const int ARCHIVE_LIMIT = 134217728;

	public function __construct(private ControllerVault $vault) {}

	public static function settings(array $db): array {
		return ['replicaTargets' => $db['replicaTargets'] ?? [], 'recoveryCreated' => $db['recoveryCreated'] ?? null,
			'replicaRevision' => hash('sha256', json_encode([$db['replicaTargets'] ?? [], $db['recoveryCreated'] ?? null, BackupSets::targets($db)], JSON_THROW_ON_ERROR))];
	}

	/** Copies are held by managed firewalls only: monitors refuse them. */
	public static function peers(array $db): array {
		$peers = [];
		foreach (ControllerGroups::resolve($db, $db['replicaTargets'] ?? []) as $node) {
			if (($db['nodes'][$node]['role'] ?? '') === 'managed') $peers[] = $node;
		}
		return $peers;
	}

	public function configure(string $revision, array $targets): void {
		$this->vault->transaction(static function (array &$db) use ($revision, $targets): void {
			if (!hash_equals(self::settings($db)['replicaRevision'], $revision)) throw new DomainException('The copy settings or targets changed. Refresh first.');
			if (!array_is_list($targets) || count($targets) > 256 || count(array_unique($targets)) !== count($targets)
				|| array_diff($targets, array_column(BackupSets::targets($db), 'value')) || (count($targets) > 1 && in_array('all', $targets, true))) {
				throw new \FreeSense\Validation\InvalidField('targets', 'Choose existing managed firewalls or groups, or select all firewalls.');
			}
			sort($targets, SORT_STRING);
			$db['replicaTargets'] = $targets;
			if ($targets === []) unset($db['replicaStatus']);
			ActivityLog::record($db, 'Controller copies saved', $targets === [] ? 'Off' : (string)count($targets) . ' selected');
		});
	}

	/** Make a new key. Only the envelope is stored, so the key is shown once and earlier keys stop working once the copies are synced. */
	public function createKey(string $revision, int $now): string {
		$key = RecoveryKey::generate();
		$this->vault->transaction(function (array &$db) use ($revision, $key, $now): void {
			if (!hash_equals(self::settings($db)['replicaRevision'], $revision)) throw new DomainException('The copy settings or targets changed. Refresh first.');
			$master = $this->vault->read('master.key', SODIUM_CRYPTO_SECRETBOX_KEYBYTES) ?? throw new RuntimeException('The controller master key is unavailable.');
			PrivateFile::replace($this->vault->directory . '/recovery.env', RecoveryKey::seal($master, RecoveryKey::bytes($key) ?? throw new RuntimeException('Invalid recovery key.')));
			$db['recoveryCreated'] = $now;
			ActivityLog::record($db, 'Recovery key created', 'Controller');
		});
		return $key;
	}

	/**
	 * Install the state held in a copy archive (see freesense-fleet replicas-export) into this empty controller.
	 * @return array{backups:int,created:int}
	 */
	public function recover(string $archivePath, #[\SensitiveParameter] string $typedKey): array {
		return $this->recoverBytes(PrivateFile::read($archivePath, self::ARCHIVE_LIMIT) ?? throw new InvalidArgumentException('The recovery archive does not exist.'), $typedKey);
	}

	/** The same recovery from an archive uploaded in the browser. */
	public function recoverUpload(\FreeSense\Http\UploadedFile $archive, #[\SensitiveParameter] string $typedKey): array {
		$stream = $archive->open();
		try { $raw = stream_get_contents($stream, self::ARCHIVE_LIMIT + 1); }
		finally { fclose($stream); }
		if (!is_string($raw) || strlen($raw) > self::ARCHIVE_LIMIT) throw new InvalidArgumentException('The recovery archive is too large.');
		return $this->recoverBytes($raw, $typedKey);
	}

	private function recoverBytes(string $raw, #[\SensitiveParameter] string $typedKey): array {
		$bytes = RecoveryKey::bytes($typedKey) ?? throw new InvalidArgumentException('Enter the recovery key as FRK- followed by 32 characters.');
		$archive = json_decode($raw, true, 5);
		if (!is_array($archive) || ($archive['format'] ?? null) !== 'freesense-fleet-replicas-v1' || !is_array($archive['items'] ?? null)) throw new InvalidArgumentException('This is not a Fleet recovery archive.');
		$items = [];
		foreach ($archive['items'] as $id => $item) {
			$data = is_array($item) && is_string($item['data'] ?? null) ? base64_decode($item['data'], true) : false;
			if (!is_string($id) || !NodeReplicaVault::validId($id) || $data === false || !hash_equals((string)($item['sha256'] ?? ''), hash('sha256', $data))) {
				throw new InvalidArgumentException('The recovery archive failed verification.');
			}
			$items[$id] = $data;
		}
		$envelope = $items['ctl.recovery'] ?? throw new InvalidArgumentException('The archive holds no recovery envelope. Use the archive of another firewall.');
		if (strlen($envelope) > self::ENVELOPE_LIMIT) throw new InvalidArgumentException('The recovery envelope is not valid.');
		$master = RecoveryKey::open($envelope, $bytes) ?? throw new InvalidArgumentException('The recovery key does not match this archive.');
		$selfs = array_filter(array_keys($items), static fn(string $id): bool => str_starts_with($id, 'ctl.self.'));
		usort($selfs, static fn(string $a, string $b): int => (int)substr($b, 9) <=> (int)substr($a, 9));
		if ($selfs === []) throw new InvalidArgumentException('The archive holds no controller backup. Use the archive of another firewall.');
		$files = ControllerSelfBackup::open($items[$selfs[0]], $master) + ['master.key' => $master, 'recovery.env' => $envelope];
		$blobs = 0;
		foreach ($items as $id => $data) {
			if (str_starts_with($id, 'cfg.')) {
				$files['backup-' . substr($id, 4) . '.bin'] = $data;
				$blobs++;
			}
		}
		$this->vault->restore($files);
		return ['backups' => $blobs, 'created' => (int)substr($selfs[0], 9)];
	}
}
